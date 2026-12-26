use rusqlite::{Connection, StatementStatus};

use super::{RESTORE_NEXT_PAGE_SQL, SCHEMA};

// SCALE-03: compare the old nullable-cursor scan with the production seek on
// the actual indexed ledger schema, using SQLite VM work rather than timing.
#[test]
fn restore_next_page_keyset_does_not_scale_with_offset() {
    const OLD_PAGING_SQL: &str = "SELECT rowid,domain FROM query_seconds WHERE ?1 IS NULL OR rowid>?1 ORDER BY rowid LIMIT 128";
    const ROW_COUNT: i64 = 4096;
    let database = Connection::open_in_memory().unwrap();
    database.execute_batch(SCHEMA).unwrap();
    database
        .execute(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<?1)
             INSERT INTO query_seconds(rowid,domain,rr_type,class,second,count)
             SELECT n,printf('d%04d.test.',n),1,1,1800000000,1 FROM ids",
            [ROW_COUNT],
        )
        .unwrap();

    let page = |sql: &str, cursor: i64| {
        let mut statement = database.prepare(sql).unwrap();
        let rows = statement
            .query_map([cursor], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        (rows, statement.get_status(StatementStatus::VmStep))
    };
    let measure = |cursor| {
        let (old_page, old_steps) = page(OLD_PAGING_SQL, cursor);
        let (new_page, new_steps) = page(RESTORE_NEXT_PAGE_SQL, cursor);
        assert_eq!(new_page.len(), 128);
        assert_eq!(new_page.first().unwrap().0, cursor + 1);
        assert_eq!(new_page.last().unwrap().0, cursor + 128);
        assert_eq!(new_page, old_page);
        (old_steps, new_steps)
    };
    // Non-null continuation cursors; the late one leaves exactly a full page.
    let (old_early, new_early) = measure(128);
    let (old_late, new_late) = measure(ROW_COUNT - 128);
    let evidence =
        format!("VM steps (early/late): old {old_early}/{old_late}, new {new_early}/{new_late}");
    eprintln!("{evidence}");
    assert!(new_early > 0 && new_late > 0, "{evidence}");
    assert!(new_early < old_early, "{evidence}");
    assert!(old_late >= old_early * 4, "{evidence}");
    assert!(new_late <= new_early + 16, "{evidence}");
    assert!(old_late >= new_late * 4, "{evidence}");
}
