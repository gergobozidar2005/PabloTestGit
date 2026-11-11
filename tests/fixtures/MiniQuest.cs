using System;
using System.Reflection;

namespace MiniQuest
{
    public class Hero
    {
        public int Health = 20;
        public int Gold;
        public void Loot(uint seed) { Gold += ReLib.Dice.Roll(seed, 6) * 10; }
    }

    internal static class Program
    {
        private static Assembly Resolve(object sender, ResolveEventArgs args)
        {
            // libraries are stored inside the executable, the way some games ship them
            string name = "MiniQuest.Libraries.ReLib." + new AssemblyName(args.Name).Name + ".dll";
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) return null;
                var raw = new byte[s.Length];
                s.Read(raw, 0, raw.Length);
                return Assembly.Load(raw);
            }
        }

        private static int Main(string[] args)
        {
            AppDomain.CurrentDomain.AssemblyResolve += Resolve;
            var hero = new Hero();
            hero.Loot(args.Length > 0 ? uint.Parse(args[0]) : 7u);
            Console.WriteLine("gold " + hero.Gold + " health " + hero.Health);
            return 0;
        }
    }
}
