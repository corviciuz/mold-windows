#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vec2 {
    pub x: i64,
    pub y: i64,
}

#[unsafe(no_mangle)]
pub extern "C" fn rs_vec2_dot(a: Vec2, b: Vec2) -> i64 {
    a.x * b.x + a.y * b.y
}

pub fn generic_fold<T: Copy + Default>(items: &[T], mut f: impl FnMut(T, T) -> T) -> T {
    let mut acc = T::default();
    for &x in items {
        acc = f(acc, x);
    }
    acc
}
