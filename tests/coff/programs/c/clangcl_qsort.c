#include <stdio.h>
#include <stdlib.h>

typedef struct {
  int id;
  double val;
} Rec;

static int cmp_rec(const void *a, const void *b) {
  const Rec *ra = (const Rec *)a;
  const Rec *rb = (const Rec *)b;
  return (ra->val > rb->val) - (ra->val < rb->val);
}

int main(void) {
  Rec arr[3] = {{1, 3.5}, {2, 1.25}, {3, 2.0}};
  qsort(arr, 3, sizeof(Rec), cmp_rec);
  printf("clangcl_c_ok:%d:%.2f\n", arr[0].id, arr[2].val);
  return (arr[0].id == 2 && arr[2].id == 1) ? 0 : 1;
}
