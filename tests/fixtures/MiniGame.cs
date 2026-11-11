using System;
using System.Collections.Generic;

namespace MiniGame
{
    public abstract class Entity
    {
        public int Health = 10;
        public string Name { get; protected set; }
        public abstract void Update(int dt);
        public virtual int Damage() => 1;
    }

    public class Player : Entity
    {
        private int _score;
        public Player() { Name = "Hero"; }
        public override void Update(int dt) { Health += dt; _score += 7 * dt; }
        public override int Damage() => 5;
        public int Score => _score;
    }

    public class Slime : Entity
    {
        public override void Update(int dt) { Health -= dt; if (Health <= 0) Console.WriteLine("slime defeated"); }
    }

    public static class World
    {
        public static readonly List<Entity> Entities = new List<Entity>();
        public static int NextSecret(uint seed) => (int)((seed * 1103515245u + 12345u) >> 16) % 100 + 1;
        public static void Tick(int dt) { foreach (var e in Entities) e.Update(dt); }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            uint seed = args.Length > 0 ? uint.Parse(args[0]) : 7u;
            var p = new Player();
            World.Entities.Add(p);
            World.Entities.Add(new Slime());
            World.Tick(3);
            Console.WriteLine($"secret {World.NextSecret(seed)} score {p.Score} hp {p.Health}");
            return 0;
        }
    }
}
