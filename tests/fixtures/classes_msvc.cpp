// freestanding: MSVC ABI RTTI without the Microsoft C++ library
extern "C" int printf_stub(const char *) { return 0; }
namespace game {
struct Entity { int hp = 10; virtual void update(int dt) = 0; virtual int damage() const { return 1; } };
struct Player : Entity { void update(int dt) override { hp += dt; printf_stub("player"); } int damage() const override { return 5; } };
struct Boss : Player { void update(int dt) override { hp -= dt; printf_stub("boss"); } virtual void roar() { printf_stub("ROAR"); } };
}
struct Timer { virtual int tick() { return 42; } };
static game::Player P; static game::Boss B;
extern "C" int mainCRTStartup() { Timer t; game::Entity *e = t.tick() > 1 ? (game::Entity*)&B : &P; e->update(t.tick()); return e->damage(); }
