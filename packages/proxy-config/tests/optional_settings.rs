//! Detect the settings that are optional in the schema by deserializing the
//! serialized default config through a recording deserializer, then verify
//! each discovered path is recognised as an unchanged `null` reset.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

use proxy_config::{Config, SettingUnchanged};
use serde::de::value::{BorrowedStrDeserializer, Error as ValueError};
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Unique temp file without a `tempfile` dev-dependency.
fn scratch_path(tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "tor-socks5-optional-settings-{tag}-{}-{}.ktav",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    path
}

/// Deserializer over `&'de ktav::Value` that records every struct field absent
/// from the serialized object as a dotted path.
struct Recording<'de> {
    value: &'de ktav::Value,
    prefix: String,
    missing: Rc<RefCell<Vec<String>>>,
}

impl<'de> Recording<'de> {
    fn child_prefix(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.prefix)
        }
    }

    fn map(&self, map: &'de ktav::ObjectMap) -> RecordingMap<'de> {
        RecordingMap {
            entries: map
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect(),
            index: 0,
            prefix: self.prefix.clone(),
            missing: Rc::clone(&self.missing),
        }
    }
}

impl<'de> Deserializer<'de> for Recording<'de> {
    type Error = ValueError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ValueError> {
        match self.value {
            ktav::Value::Null => visitor.visit_unit(),
            ktav::Value::Bool(value) => visitor.visit_bool(*value),
            ktav::Value::Integer(scalar) => {
                let text = scalar.as_str();
                if let Ok(value) = text.parse::<i64>() {
                    visitor.visit_i64(value)
                } else if let Ok(value) = text.parse::<u64>() {
                    visitor.visit_u64(value)
                } else {
                    visitor.visit_borrowed_str(text)
                }
            }
            ktav::Value::Float(scalar) => match scalar.as_str().parse::<f64>() {
                Ok(value) => visitor.visit_f64(value),
                Err(_) => visitor.visit_borrowed_str(scalar.as_str()),
            },
            ktav::Value::String(scalar) => visitor.visit_borrowed_str(scalar.as_str()),
            ktav::Value::Array(items) => visitor.visit_seq(RecordingSeq {
                entries: items.iter().collect(),
                index: 0,
                prefix: self.prefix,
                missing: self.missing,
            }),
            ktav::Value::Object(map) => visitor.visit_map(self.map(map)),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ValueError> {
        match self.value {
            ktav::Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, ValueError> {
        let ktav::Value::Object(map) = self.value else {
            return Err(ValueError::custom("expected an object for a struct"));
        };
        let mut missing = Vec::new();
        for field in fields {
            if map.get(*field).is_none() {
                missing.push(self.child_prefix(field));
            }
        }
        if !missing.is_empty() {
            self.missing.borrow_mut().extend(missing);
        }
        visitor.visit_map(self.map(map))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, ValueError> {
        match self.value {
            ktav::Value::String(scalar) => {
                visitor.visit_enum(BorrowedStrDeserializer::<ValueError>::new(scalar.as_str()))
            }
            other => Err(ValueError::custom(format!(
                "expected an enum variant name, got {other:?}"
            ))),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct newtype_struct seq tuple tuple_struct map
        identifier ignored_any
    }
}

struct RecordingMap<'de> {
    entries: Vec<(&'de str, &'de ktav::Value)>,
    index: usize,
    prefix: String,
    missing: Rc<RefCell<Vec<String>>>,
}

impl<'de> MapAccess<'de> for RecordingMap<'de> {
    type Error = ValueError;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, ValueError> {
        let Some(&(key, _)) = self.entries.get(self.index) else {
            return Ok(None);
        };
        seed.deserialize(BorrowedStrDeserializer::new(key))
            .map(Some)
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, ValueError> {
        let &(key, value) = &self.entries[self.index];
        self.index += 1;
        let prefix = if self.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.prefix)
        };
        seed.deserialize(Recording {
            value,
            prefix,
            missing: Rc::clone(&self.missing),
        })
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len() - self.index)
    }
}

struct RecordingSeq<'de> {
    entries: Vec<&'de ktav::Value>,
    index: usize,
    prefix: String,
    missing: Rc<RefCell<Vec<String>>>,
}

impl<'de> SeqAccess<'de> for RecordingSeq<'de> {
    type Error = ValueError;

    fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, ValueError> {
        let Some(&value) = self.entries.get(self.index) else {
            return Ok(None);
        };
        let prefix = format!("{}[{}]", self.prefix, self.index);
        self.index += 1;
        seed.deserialize(Recording {
            value,
            prefix,
            missing: Rc::clone(&self.missing),
        })
        .map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len() - self.index)
    }
}

#[test]
fn default_config_omits_exactly_the_optional_settings_paths() {
    let value = ktav::ser::to_value(&Config::default()).expect("default config serialises");
    let missing = Rc::new(RefCell::new(Vec::new()));
    let config = Config::deserialize(Recording {
        value: &value,
        prefix: String::new(),
        missing: Rc::clone(&missing),
    })
    .expect("serialized default config deserializes");
    assert_eq!(config.security.max_connections, 256);
    let discovered: Vec<String> = missing.borrow().clone();
    assert_eq!(
        discovered,
        ["pre_proxies", "post_proxies", "tor.exit_country"]
    );
}

#[test]
fn every_optional_setting_resets_to_default_without_changing_the_file() {
    let value = ktav::ser::to_value(&Config::default()).expect("default config serialises");
    let missing = Rc::new(RefCell::new(Vec::new()));
    Config::deserialize(Recording {
        value: &value,
        prefix: String::new(),
        missing: Rc::clone(&missing),
    })
    .expect("serialized default config deserializes");
    let discovered: Vec<String> = missing.borrow().clone();

    let original = "listen: 127.0.0.1:1080\n";
    for path in &discovered {
        let file = scratch_path(&path.replace('.', "_"));
        std::fs::write(&file, original).expect("seed config");
        let called = Cell::new(false);

        let result = Config::write_setting(&file, path, &None::<String>, |_| {
            called.set(true);
            Ok(())
        });
        let err = result.expect_err("absent optional setting is unchanged");
        assert!(
            err.downcast_ref::<SettingUnchanged>().is_some(),
            "{path}: {err:#}"
        );
        assert!(
            called.get(),
            "{path}: null reset validates the composed config"
        );
        assert_eq!(
            std::fs::read_to_string(&file).expect("read config"),
            original,
            "{path}"
        );
        let _ = std::fs::remove_file(&file);
    }
}

#[test]
fn tor_exit_country_unset_is_reported_unchanged() {
    let file = scratch_path("tor_exit_country_unset");
    let original = "listen: 127.0.0.1:1080\n";
    std::fs::write(&file, original).expect("seed config");
    let called = Cell::new(false);

    let err = Config::write_setting(&file, "tor.exit_country", &None::<String>, |_| {
        called.set(true);
        Ok(())
    })
    .expect_err("unset tor.exit_country is unchanged");
    assert!(err.downcast_ref::<SettingUnchanged>().is_some(), "{err:#}");
    assert!(called.get(), "null reset validates the composed config");
    assert_eq!(
        std::fs::read_to_string(&file).expect("read config"),
        original
    );
    let _ = std::fs::remove_file(&file);
}

#[test]
fn tor_exit_country_set_then_reset_removes_it_from_the_file() {
    let file = scratch_path("tor_exit_country_reset");
    std::fs::write(&file, "listen: 127.0.0.1:1080\n").expect("seed config");

    Config::write_setting(&file, "tor.exit_country", &"DE", |cfg| {
        assert_eq!(
            cfg.tor
                .exit_country
                .map(|country| country.as_str().to_owned()),
            Some("DE".to_owned())
        );
        Ok(())
    })
    .expect("tor.exit_country can be set");

    let set_body = std::fs::read_to_string(&file).expect("read config");
    assert!(set_body.contains("exit_country"), "{set_body}");
    let set_cfg: Config = ktav::from_str(&set_body).expect("updated config parses");
    assert_eq!(
        set_cfg
            .tor
            .exit_country
            .map(|country| country.as_str().to_owned()),
        Some("DE".to_owned())
    );

    Config::write_setting(&file, "tor.exit_country", &None::<String>, |cfg| {
        assert!(cfg.tor.exit_country.is_none());
        Ok(())
    })
    .expect("tor.exit_country can be reset to its default");

    let reset_body = std::fs::read_to_string(&file).expect("read config");
    assert!(!reset_body.contains("exit_country"), "{reset_body}");
    let reset_cfg: Config = ktav::from_str(&reset_body).expect("reset config parses");
    assert!(reset_cfg.tor.exit_country.is_none());
    let _ = std::fs::remove_file(&file);
}
