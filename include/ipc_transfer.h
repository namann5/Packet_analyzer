#pragma once
#include <cstddef>

namespace DPI {
// The operation returns bytes transferred, zero on disconnect or negative on error.
template<class Operation>
bool transferExact(std::size_t length, Operation operation) {
    std::size_t offset = 0;
    while (offset < length) {
        const auto count = operation(offset, length - offset);
        if (count <= 0 || static_cast<std::size_t>(count) > length - offset) return false;
        offset += static_cast<std::size_t>(count);
    }
    return true;
}
}
