#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  int id;
  int score;
} Item;

static int cmp_item(const void *a, const void *b) {
  const Item *ia = (const Item *)a;
  const Item *ib = (const Item *)b;
  return ia->score - ib->score;
}

int main(int argc, char **argv) {
  Item items[] = {{1, 30}, {2, 10}, {3, 20}};
  qsort(items, 3, sizeof(Item), cmp_item);
  int sum = 0;
  for (int i = 0; i < 3; ++i) {
    sum += items[i].score * (i + 1);
  }
  const char *tag = (argc > 1) ? argv[1] : "default";
  printf("c_ok:%s:%d:%d\n", tag, items[0].id, sum);
  return (items[0].id == 2 && sum == 140) ? 0 : 1;
}
