#include "ipc_emitter.h"
#include <iostream>
#include <string>

// A single producer with a stable fixture ID per event. Only used in local QA.
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    DPI::IPCEmitter sender;
    sender.connect("127.0.0.1", static_cast<uint16_t>(std::stoi(argv[1])));
    int first, count;
    while (std::cin >> first >> count) {
        if (first < 0 || count < 1 || count > 20000) return 2;
        std::string accepted;
        for (int i = 0; i < count; ++i) {
            auto event = "{\"event\":\"security_alert\",\"alert_type\":\"QA\",\"fixture_id\":" +
                         std::to_string(first + i) + "}";
            accepted += sender.sendRawJson(event) ? '1' : '0';
        }
        std::cout << accepted << std::endl;
    }
}
