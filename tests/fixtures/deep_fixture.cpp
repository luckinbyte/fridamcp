// deep_fixture.cpp — Multi-layered containers for MCP testing.
//
// Structures:
//   Item             { id, value, name }
//   Player           { id, name, level, hp, inventory: vector<Item>,
//                      equipment: map<int,Item>, stats: unordered_map<string,int> }
//   Guild            { id, name, leader_id, members: vector<int64_t>,
//                      metadata: map<string,string> }
//   GameServer       (singleton)
//       players_     : map<int64_t, Player>
//       guilds_      : unordered_map<int, Guild>
//       leaderboard_ : map<string, map<int64_t, double>>
//       registry_    : vector<Callback>
//
// Build: build_deep_fixture.bat (MSVC x64, /Zi)
// Run:   deep_fixture.exe → prints PID, loops forever.

#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <functional>

// ---- data types ----

struct Item {
    int         id;
    int         value;
    std::string name;
};

struct Player {
    int64_t                          id;
    std::string                      name;
    int                              level;
    int                              hp;
    std::vector<Item>                inventory;    // vector of structs
    std::map<int, Item>              equipment;    // map<int, struct>
    std::unordered_map<std::string, int> stats;    // unordered_map<string, int>
};

struct Guild {
    int                          id;
    std::string                  name;
    int64_t                      leader_id;
    std::vector<int64_t>         members;          // vector of player IDs
    std::map<std::string, std::string> metadata;   // map<string, string>
};

using Callback = std::function<void(int)>;

// ---- singleton game server ----

class GameServer {
public:
    static GameServer& instance() {
        static GameServer inst;
        return inst;
    }

    // accessors (out-of-line, /Ob0 friendly)
    const std::map<int64_t, Player>&           getPlayers()     const { return players_; }
    const std::unordered_map<int, Guild>&      getGuilds()      const { return guilds_; }
    const std::map<std::string, std::map<int64_t, double>>& getLeaderboard() const { return leaderboard_; }
    const std::vector<Callback>&               getRegistry()    const { return registry_; }

    int getOnlineCount() const { return static_cast<int>(players_.size()); }
    int getGuildCount()  const { return static_cast<int>(guilds_.size()); }

private:
    GameServer() {
        // --- players (5 players with nested containers) ---
        auto make_item = [](int id, int val, const char* name) {
            return Item{id, val, name};
        };

        Player alice;
        alice.id    = 1001;
        alice.name  = "Alice";
        alice.level = 80;
        alice.hp    = 15000;
        alice.inventory = {
            make_item(1, 50, "health_potion"),
            make_item(2, 30, "mana_potion"),
            make_item(3, 100, "fire_scroll"),
        };
        alice.equipment[1] = make_item(101, 500, "iron_sword");
        alice.equipment[2] = make_item(102, 300, "leather_armor");
        alice.equipment[5] = make_item(105, 800, "ring_of_power");
        alice.stats["strength"]     = 85;
        alice.stats["intelligence"] = 40;
        alice.stats["agility"]      = 60;

        Player bob;
        bob.id    = 1002;
        bob.name  = "Bob";
        bob.level = 45;
        bob.hp    = 8000;
        bob.inventory = {
            make_item(4, 20, "arrow"),
            make_item(5, 15, "bolt"),
        };
        bob.equipment[1] = make_item(103, 200, "short_bow");
        bob.stats["strength"]     = 30;
        bob.stats["intelligence"] = 70;
        bob.stats["agility"]      = 90;

        Player charlie;
        charlie.id    = 1003;
        charlie.name  = "Charlie";
        charlie.level = 60;
        charlie.hp    = 12000;
        charlie.inventory = {
            make_item(6, 200, "mithril_ore"),
        };
        charlie.equipment[3] = make_item(104, 600, "war_hammer");
        charlie.stats["strength"]     = 95;
        charlie.stats["intelligence"] = 20;
        charlie.stats["agility"]      = 35;

        players_[1001] = std::move(alice);
        players_[1002] = std::move(bob);
        players_[1003] = std::move(charlie);

        // --- guilds (2 guilds with nested data) ---
        Guild dragons;
        dragons.id        = 1;
        dragons.name      = "DragonSlayers";
        dragons.leader_id = 1001;
        dragons.members   = {1001, 1003};
        dragons.metadata["motto"]    = "Burn them all";
        dragons.metadata["founded"]  = "2024-01-15";
        dragons.metadata["level"]    = "50";

        Guild shadows;
        shadows.id        = 2;
        shadows.name      = "ShadowThieves";
        shadows.leader_id = 1002;
        shadows.members   = {1002};
        shadows.metadata["motto"]    = "Silent and deadly";
        shadows.metadata["founded"]  = "2024-03-20";

        guilds_[1] = std::move(dragons);
        guilds_[2] = std::move(shadows);

        // --- leaderboard: map<string, map<int64_t, double>> ---
        std::map<int64_t, double> dmg_board;
        dmg_board[1001] = 150000.0;
        dmg_board[1003] = 120000.0;
        dmg_board[1002] =  80000.0;
        leaderboard_["damage"] = std::move(dmg_board);

        std::map<int64_t, double> heal_board;
        heal_board[1002] = 50000.0;
        heal_board[1001] = 30000.0;
        leaderboard_["healing"] = std::move(heal_board);

        // --- registry: vector<Callback> (empty — just proves layout) ---
        registry_.push_back([](int x) { (void)x; });
    }

    std::map<int64_t, Player>                  players_;
    std::unordered_map<int, Guild>             guilds_;
    std::map<std::string, std::map<int64_t, double>> leaderboard_;
    std::vector<Callback>                      registry_;
};

// ---- main ----

int main() {
    auto& gs = GameServer::instance();

    printf("PID=%lu\n", (unsigned long)GetCurrentProcessId());
    printf("Players: %d\n", gs.getOnlineCount());
    printf("Guilds:  %d\n", gs.getGuildCount());
    fflush(stdout);

    // Print some data so you can verify at a glance
    for (auto& [id, p] : gs.getPlayers()) {
        printf("  [%lld] %s lv%d hp%d inv=%zu eq=%zu stats=%zu\n",
               (long long)id, p.name.c_str(), p.level, p.hp,
               p.inventory.size(), p.equipment.size(), p.stats.size());
    }
    for (auto& [id, g] : gs.getGuilds()) {
        printf("  [guild %d] %s leader=%lld members=%zu meta=%zu\n",
               id, g.name.c_str(), (long long)g.leader_id,
               g.members.size(), g.metadata.size());
    }
    fflush(stdout);

    for (;;) { Sleep(1000); }
    return 0;
}
