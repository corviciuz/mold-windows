#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

struct BaseShape {
  virtual ~BaseShape() = default;
  virtual int weight() const = 0;
};

struct BoxShape : BaseShape {
  int w;
  explicit BoxShape(int w) : w(w) {}
  int weight() const override { return w * 2; }
};

struct Tracer {
  std::vector<int> *log;
  int id;
  Tracer(std::vector<int> *log, int id) : log(log), id(id) {}
  ~Tracer() { log->push_back(id); }
};

static int risky_calc(std::vector<int> &dtor_log, int v) {
  Tracer t(&dtor_log, 99);
  if (v < 0) {
    throw std::runtime_error("neg");
  }
  return v + 10;
}

int main() {
  std::vector<int> log;
  int caught = 0;
  try {
    (void)risky_calc(log, -1);
  } catch (const std::runtime_error &e) {
    if (std::string(e.what()) == "neg") {
      caught = 1;
    }
  }

  std::unique_ptr<BaseShape> shape = std::make_unique<BoxShape>(7);
  BoxShape *casted = dynamic_cast<BoxShape *>(shape.get());
  std::map<std::string, int> kv{{"alpha", 11}, {"beta", 31}};
  int total = kv["alpha"] + kv["beta"];
  if (!caught || log.size() != 1 || log[0] != 99 || !casted || casted->weight() != 14 || total != 42) {
    return 1;
  }
  std::cout << "cpp_exc_rtti_ok:" << casted->weight() << ":" << total << "\n";
  return 0;
}
