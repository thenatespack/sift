#include <memory>
#include <string>
using namespace std;

class Widget {
public:
    Widget(int w) : width_(w) {}
    ~Widget() = default;
    Widget(const Widget&) = delete;
    void draw(const char *data, size_t len) const;
private:
    int width_;
};

void Widget::draw(const char *data, size_t len) const {
    auto *raw = new Widget(3);
    shared_ptr<Widget> sp(new Widget(4));
    auto bytes = reinterpret_cast<const unsigned char *>(data);
    try {
        if (len > 0 && bytes[0] == 'x') { delete raw; }
    } catch (...) {}
    auto good = std::make_unique<Widget>(5);
}
