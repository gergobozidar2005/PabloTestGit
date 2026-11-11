#include <cstdio>
namespace game {
struct Entity { int hp = 10; virtual ~Entity() {} virtual void update(int dt) = 0; virtual int damage() const { return 1; } };
struct Player : Entity { void update(int dt) override { hp += dt; std::printf("player hp %d\n", hp); } int damage() const override { return 5; } };
struct Boss : Player { void update(int dt) override { hp -= dt; std::puts("boss update"); } virtual void roar() { std::puts("ROAR"); } };
}
struct Timer { virtual int tick() { return 42; } };
int main(int argc, char **) {
    game::Entity *e = argc > 1 ? static_cast<game::Entity*>(new game::Boss) : new game::Player;
    Timer t; e->update(t.tick()); int d = e->damage(); delete e; return d;
}
