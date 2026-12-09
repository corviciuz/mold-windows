#include <string>

struct AccPair {
  int left;
  int right;
  int sum() const { return left + right; }
};

template <typename T>
inline T dup_scale(T x, T mul) {
  return x * mul;
}

int cpp_lib_compute(AccPair p, int factor) {
  return dup_scale(p.sum(), factor);
}

std::string cpp_lib_greet(const char *who) {
  return std::string("cpp_dll:") + who;
}

int cpp_lib_counter = 21;
