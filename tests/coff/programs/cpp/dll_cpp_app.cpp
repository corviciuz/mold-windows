#include <iostream>
#include <string>

struct AccPair {
  int left;
  int right;
  int sum() const { return left + right; }
};

int cpp_lib_compute(AccPair p, int factor);
std::string cpp_lib_greet(const char *who);
extern int cpp_lib_counter;

int main() {
  AccPair p{3, 4};
  int res = cpp_lib_compute(p, 5);
  std::string msg = cpp_lib_greet("ok");
  std::cout << msg << ":" << res << ":" << cpp_lib_counter << "\n";
  return (msg == "cpp_dll:ok" && res == 35 && cpp_lib_counter == 21) ? 0 : 1;
}
