// Fixture target for gdbwin end-to-end testing.
//
// Build with debug info (/Zi, produces a PDB), run it, note its PID, then point
// gdbwin at it with --pid <PID>. The program populates a singleton GameWorld
// with a std::map<int,Player>, std::unordered_map<int,Item> and std::vector<Item>,
// and exposes out-of-line accessors (Instance / FindPlayer) so the Frida-based
// tools can reach nested data without needing inlined STL methods.
//
// Example expressions the MCP tools can resolve against this process:
//   GameWorld::Instance()->FindPlayer(1001)->hp
//   GameWorld::Instance()->players[1001].items[0].name
//   GameWorld::Instance()->items[500].value
//   (GameWorld::Instance()->players)[1001]   // container tools, not evaluate

#include <cstdio>
#include <map>
#include <unordered_map>
#include <vector>
#include <string>
#include <thread>
#include <chrono>
#include <process.h>   // _getpid

struct Item {
    int id = 0;
    int value = 0;
    std::string name;
};

struct Player {
    int id = 0;
    std::string name;
    int hp = 0;
    std::vector<Item> items;
};

class GameWorld {
public:
    static GameWorld* Instance();      // out-of-line singleton accessor
    Player* FindPlayer(int id);        // out-of-line accessor (callable from the debugger)

    std::map<int, Player> players;
    std::unordered_map<int, Item> items;

private:
    GameWorld() = default;
    static GameWorld* s_inst;
};

GameWorld* GameWorld::s_inst = nullptr;

GameWorld* GameWorld::Instance() {
    if (!s_inst) {
        s_inst = new GameWorld();
    }
    return s_inst;
}

Player* GameWorld::FindPlayer(int id) {
    auto it = players.find(id);
    return it == players.end() ? nullptr : &it->second;
}

int main() {
    GameWorld* w = GameWorld::Instance();

    for (int id = 1001; id <= 1003; ++id) {
        Player p;
        p.id = id;
        p.name = "player" + std::to_string(id);
        p.hp = 100 + (id - 1000);
        p.items.push_back({id * 10 + 0, 50, "potion"});
        p.items.push_back({id * 10 + 1, 5, "arrow"});
        w->players.emplace(id, std::move(p));
    }
    w->items.emplace(500, Item{500, 999, "gem"});
    w->items.emplace(501, Item{501, 12, "key"});

    int pid = _getpid();
    printf("PID=%d\n", pid);
    fflush(stdout);
    fprintf(stderr,
            "fixture pid=%d\n"
            "try: GameWorld::Instance()->FindPlayer(1001)->hp\n"
            "try: GameWorld::Instance()->items[500].value\n",
            pid);

    // Stay alive so it can be attached.
    for (;;) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    return 0;
}
