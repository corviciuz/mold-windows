#include <stdint.h>

#ifdef _WIN32
#  define PLUGIN_API __declspec(dllexport)
#else
#  define PLUGIN_API
#endif

static _Thread_local int tls_acc = 5;

PLUGIN_API int plugin_magic_data = 100;

PLUGIN_API int plugin_step(int delta) {
  tls_acc += delta;
  return tls_acc;
}

PLUGIN_API int64_t plugin_dot(int a, int b, int c, int d) {
  return (int64_t)a * c + (int64_t)b * d;
}
