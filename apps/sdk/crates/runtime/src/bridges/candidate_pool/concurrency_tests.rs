    /// Two competing transactions serialize on the pool lock: both mutations
    /// land, and a consumed entry stays consumed (no blind union).
    /// Forcing: T2 is parked before its acquisition and released only while
    /// T1 provably owns the lock (parked after its load, unreleased). T1's
    /// gate is released after T2 completes, or — when T2 is correctly still
    /// blocked — after a guard timeout; the timeout only picks the releaser,
    /// the lock itself orders the correct-mode outcome.
    #[test]
    fn competing_transactions_serialize_and_removals_stay_removed() {
        let dir = tmp_dir();
        let path = dir.join("c.log");
        let mut seed = CandidatePool::load(path.clone()).unwrap();
        assert_eq!(seed.merge(vec![b(A), b(B)], &HashSet::new()), 2);
        seed.save().unwrap();

        let pre = crate::test_seams::ParkedGate::arm(crate::test_seams::Site::PreAcquire, &path);
        let post = crate::test_seams::ParkedGate::arm(crate::test_seams::Site::PostLoad, &path);
        let post_for_t2 = post.clone();
        let (t2_done_tx, t2_done_rx) = std::sync::mpsc::channel();
        let t2_path = path.clone();
        let t2 = std::thread::spawn(move || {
            let out = CandidatePool::transaction(&t2_path, |p| p.take(1));
            post_for_t2.release();
            let _ = t2_done_tx.send(());
            out
        });
        pre.wait_parked(HANG_GUARD);

        let t1_path = path.clone();
        let t1 = std::thread::spawn(move || {
            CandidatePool::transaction(&t1_path, |p| p.merge([b(WT)], &HashSet::new()))
        });
        post.wait_parked(HANG_GUARD);

        // T2 now reaches its acquisition while T1 owns the lock.
        pre.release();
        let _t2_finished = t2_done_rx.recv_timeout(UNBLOCK_GUARD).is_ok();
        // In the locked case T2 is still waiting; in the lock-bypass
        // negative control it already saved. Release T1 in either case so
        // the final state assertions report the bypass instead of hanging.
        post.release();

        let added = t1.join().unwrap().unwrap();
        let taken = t2.join().unwrap().unwrap();
        assert_eq!(added, 1, "T1 adds WT");
        assert_eq!(taken, vec![b(A)], "T2 removes the front entry, A");

        let mut final_pool = CandidatePool::load(path).unwrap();
        assert_eq!(
            final_pool.take(10),
            vec![b(B), b(WT)],
            "the competing addition must survive and the consumed A must stay removed"
        );
        let _ = fs::remove_dir_all(&dir);
    }
