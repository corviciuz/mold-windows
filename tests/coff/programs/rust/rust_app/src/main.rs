use std::cell::Cell;
use std::thread;

use mold_phase8_rust_lib::{Vec2, generic_fold, rs_vec2_dot};

thread_local! {
    static TLS_SLOT: Cell<i64> = const { Cell::new(7) };
}

fn main() {
    let panicked = std::panic::catch_unwind(|| {
        panic!("expected_unwind");
    })
    .is_err();
    assert!(panicked);

    let handle = thread::spawn(|| {
        TLS_SLOT.with(|c| {
            c.set(c.get() + 5);
            c.get()
        })
    });
    let worker_tls = handle.join().unwrap();
    let main_tls = TLS_SLOT.with(|c| c.get());
    assert_eq!(worker_tls, 12);
    assert_eq!(main_tls, 7);

    let dot = rs_vec2_dot(Vec2 { x: 3, y: 4 }, Vec2 { x: 10, y: 20 });
    let sum = generic_fold(&[10_i64, 20, 12], |a, b| a + b);
    assert_eq!(dot, 110);
    assert_eq!(sum, 42);
    println!("rust_app_ok:{dot}:{sum}:{worker_tls}:{main_tls}");
}
