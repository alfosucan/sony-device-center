#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace sony::protocol {

struct UpdateParams {
    std::string categoryId;
    std::string serviceId;
    std::string nationCode;
    std::string language;
    std::string serialNumber;
    std::optional<uint8_t> batteryThreshold;
    std::optional<uint8_t> batteryThresholdInterrupt;
    std::string uniqueId;
};

} // namespace sony::protocol
