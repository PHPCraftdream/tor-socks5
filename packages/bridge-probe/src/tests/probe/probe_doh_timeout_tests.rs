use crate::dns::*;
use crate::probe::*;
use crate::*;

#[tokio::test(start_paused = true)]
async fn silent_doh_falls_back_to_remembered_addresses_for_64_hosts_within_budget() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    install_fake_doh_wave_search(std::sync::Arc::new(|_query: &str| {
        Box::pin(std::future::pending())
    }));

    let hosts: Vec<String> = (0..64)
        .map(|i| format!("silent-doh-{i}.test.invalid"))
        .collect();
    let ips: Vec<IpAddr> = (0..64)
        .map(|i| IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10 + i as u8)))
        .collect();
    let resolved_at_unix = now_unix() - 60;
    {
        let mut store = disk_fallback_store().lock().unwrap();
        for (host, ip) in hosts.iter().zip(ips.iter()) {
            store.insert(
                host.clone(),
                PersistedAnswer {
                    addrs: vec![*ip],
                    resolved_at_unix,
                },
            );
        }
    }

    let started = tokio::time::Instant::now();
    let results = futures::future::join_all(hosts.iter().map(|host| {
        tokio::time::timeout(
            MIN_DNS_RESOLVE_TIMEOUT,
            resolve_addrs(host, 443, ResolverPolicy::default()),
        )
    }))
    .await;
    for (i, result) in results.into_iter().enumerate() {
        match result {
            Ok(Ok(addrs)) => assert_eq!(
                addrs,
                vec![SocketAddr::new(ips[i], 443)],
                "host {i} must fall back to its remembered address"
            ),
            Ok(Err(error)) => panic!("host {i} failed to resolve: {error}"),
            Err(_) => panic!("host {i} exceeded MIN_DNS_RESOLVE_TIMEOUT"),
        }
    }
    assert!(
        started.elapsed() < MIN_DNS_RESOLVE_TIMEOUT,
        "all 64 hosts must resolve within budget; took {:?}",
        started.elapsed()
    );

    clear_fake_doh_wave_search();
    {
        let mut store = disk_fallback_store().lock().unwrap();
        for host in &hosts {
            store.remove(host);
        }
    }
    for host in &hosts {
        forget_dns_answer(host);
    }
}

#[tokio::test(start_paused = true)]
async fn silent_doh_reaches_system_fallback_within_budget() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    install_fake_doh_wave_search(std::sync::Arc::new(|_query: &str| {
        Box::pin(std::future::pending())
    }));

    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        MIN_DNS_RESOLVE_TIMEOUT,
        resolve_addrs(
            "127.0.0.1",
            443,
            ResolverPolicy {
                doh_enabled: true,
                system_fallback: true,
            },
        ),
    )
    .await;
    let addrs = result
        .expect("system fallback must complete within MIN_DNS_RESOLVE_TIMEOUT")
        .expect("system fallback resolution must succeed");
    assert_eq!(addrs, vec![SocketAddr::from(([127, 0, 0, 1], 443))]);
    assert!(
        started.elapsed() < MIN_DNS_RESOLVE_TIMEOUT,
        "system fallback must finish within budget; took {:?}",
        started.elapsed()
    );

    clear_fake_doh_wave_search();
    forget_dns_answer("127.0.0.1");
}
