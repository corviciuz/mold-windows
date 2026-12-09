#include <stdint.h>
#include <stdio.h>

typedef struct {
  int64_t x;
  int64_t y;
} Vec2;

extern int64_t rs_vec2_dot(Vec2 a, Vec2 b);

int main(void) {
  int64_t v = rs_vec2_dot((Vec2){6, 7}, (Vec2){10, 2});
  printf("c_calls_rust_dll:%lld\n", (long long)v);
  return (v == 74) ? 0 : 1;
}
