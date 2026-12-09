#include <stdint.h>
#include <stdio.h>
#include <windows.h>

extern int plugin_magic_data;
extern int plugin_step(int delta);
extern int64_t plugin_dot(int a, int b, int c, int d);

int main(void) {
  HMODULE mod = GetModuleHandleA("dll_plugin.dll");
  if (!mod) {
    mod = LoadLibraryA("dll_plugin.dll");
  }
  if (!mod) {
    fprintf(stderr, "failed to locate dll_plugin.dll\n");
    return 10;
  }
  typedef int (*step_fn)(int);
  step_fn dyn_step = (step_fn)(void *)GetProcAddress(mod, "plugin_step");
  if (!dyn_step) {
    fprintf(stderr, "GetProcAddress failed\n");
    return 11;
  }
  int s1 = plugin_step(3);
  int s2 = dyn_step(4);
  int64_t d = plugin_dot(3, 4, 10, 20);
  printf("c_dll_ok:%d:%d:%d:%lld\n", plugin_magic_data, s1, s2, (long long)d);
  return (plugin_magic_data == 100 && s1 == 8 && s2 == 12 && d == 110) ? 0 : 1;
}
