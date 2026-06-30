// gateapp_test.cpp — Simulated GateApp for MCP integration testing.
//
// CGateEntityManager singleton with std::map<int, PlayerEntity>.
// Compile: build_gateapp.bat (MSVC x86, /Zi for PDB).
// Run:     gateapp_test.exe  → prints PID, then loops forever.

#include <windows.h>
#include <cstdio>
#include <map>
#include <string>

// ---- PlayerEntity (mirrors the real game struct) ----

struct PlayerEntity {
    std::string name;
    int level;
    int playerClass;   // 1=Warrior, 2=Mage, 3=Archer
    int hp;
    int maxHp;
};

// ---- CGateEntityManager (singleton with entity map) ----

class CGateEntityManager {
public:
    static CGateEntityManager& instance() {
        static CGateEntityManager inst;
        return inst;
    }

    std::map<int, PlayerEntity>& getEntityMap() {
        return entityMap_;
    }

    int getOnlineCount() const {
        return static_cast<int>(entityMap_.size());
    }

private:
    CGateEntityManager() {
        entityMap_[1001] = {"Alice",   80, 1, 15000, 15000};
        entityMap_[1002] = {"Bob",     45, 2,  8000, 10000};
        entityMap_[1003] = {"Charlie", 60, 3, 12000, 12000};
        entityMap_[1004] = {"Diana",   90, 1, 18000, 18000};
        entityMap_[1005] = {"Eve",     30, 2,  5000,  8000};
    }

    std::map<int, PlayerEntity> entityMap_;
};

// ---- main ----

int main() {
    // Force singleton init so the data is available immediately.
    auto& mgr = CGateEntityManager::instance();

    printf("PID=%d\n", GetCurrentProcessId());
    printf("Players online: %d\n", mgr.getOnlineCount());
    fflush(stdout);

    // Keep the process alive (like a running game server).
    while (true) {
        Sleep(1000);
    }
    return 0;
}
