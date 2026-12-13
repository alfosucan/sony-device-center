#pragma once

#include "sony/protocol/UpdateParams.h"
#include "sony/protocol/SonyError.h"
#include "sony/protocol/SonyProtocolSession.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// AutoMagic distribution parameters over the update table. Both generations
// use 0x36 GET_PARAM / 0x37 RET_PARAM, but with different schemes:
//
//  - V1 (e.g. WH-1000XM4): one field per request. Inquired types:
//    0x02 CATEGORY_ID, 0x03 SERVICE_ID, 0x04 NATION_CODE, 0x05 LANGUAGE,
//    0x06 SERIAL_NUMBER, 0x08/0x0A battery thresholds (raw byte).
//    Verified live against a WH-1000XM4.
//  - V2 MTK family (e.g. earbuds): combined RET payload of length-prefixed
//    strings (category, service, nation, language, serial) + two threshold
//    bytes + uniqueId, selected by transfer-mode subtype.
//
// The values feed the info-file URL used by the official app:
// https://info.update.sony.net/<categoryId>/<serviceId>/info/info.xml
// See data/firmware-update-analysis.md in the repo root.
namespace sony::protocol::detail {

// Update-table bytes shared by both generations.
enum class UpdateOpcode : uint8_t {
    GetParam = 0x36,
    RetParam = 0x37,
};

// V1 inquired types: one field per request.
enum class UpdateFieldV1 : uint8_t {
    CategoryId = 0x02,
    ServiceId = 0x03,
    NationCode = 0x04,
    Language = 0x05,
    SerialNumber = 0x06,
    BatteryThreshold = 0x08,
    BatteryThresholdInterrupt = 0x0A,
};

inline bool readLengthPrefixedString(const std::vector<uint8_t>& data, size_t& i, std::string& out) {
    if (i >= data.size()) {
        return false;
    }
    const size_t n = data[i++];
    if (i + n > data.size()) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(data.data() + i), n);
    i += n;
    return true;
}

inline bool isPrintableAscii(const std::string& s) {
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 0x20 && c < 0x7f; });
}

// V1 scheme: query each field with its own inquired type.
inline std::optional<UpdateParams> queryUpdateParamsV1(SonyProtocolSession& session) {
    UpdateParams p;

    const auto queryString = [&session](UpdateFieldV1 field, std::string& out) -> bool {
        const uint8_t type = static_cast<uint8_t>(field);
        try {
            auto resp = session.sendAndAwaitResponse(
                SonyFrame{ .type = DataType::DataMdr,
                           .payload = {static_cast<uint8_t>(UpdateOpcode::GetParam), type} },
                static_cast<uint8_t>(UpdateOpcode::RetParam),
                type,
                std::chrono::milliseconds(1000)
            );
            size_t i = 2;
            return resp.payload.size() >= 3 && readLengthPrefixedString(resp.payload, i, out) &&
                   isPrintableAscii(out);
        } catch (const SonyException&) {
            return false;
        }
    };
    const auto queryByte = [&session](UpdateFieldV1 field, uint8_t& out) -> bool {
        const uint8_t type = static_cast<uint8_t>(field);
        try {
            auto resp = session.sendAndAwaitResponse(
                SonyFrame{ .type = DataType::DataMdr,
                           .payload = {static_cast<uint8_t>(UpdateOpcode::GetParam), type} },
                static_cast<uint8_t>(UpdateOpcode::RetParam),
                type,
                std::chrono::milliseconds(1000)
            );
            if (resp.payload.size() >= 3) {
                out = resp.payload[2];
                return true;
            }
            return false;
        } catch (const SonyException&) {
            return false;
        }
    };

    if (!queryString(UpdateFieldV1::CategoryId, p.categoryId)) {
        return std::nullopt;
    }
    if (!queryString(UpdateFieldV1::ServiceId, p.serviceId)) {
        return std::nullopt;
    }
    if (p.categoryId.empty() || p.serviceId.empty()) {
        return std::nullopt;
    }
    queryString(UpdateFieldV1::NationCode, p.nationCode);
    queryString(UpdateFieldV1::Language, p.language);
    queryString(UpdateFieldV1::SerialNumber, p.serialNumber);
    uint8_t threshold = 0;
    if (queryByte(UpdateFieldV1::BatteryThreshold, threshold)) {
        p.batteryThreshold = threshold;
    }
    if (queryByte(UpdateFieldV1::BatteryThresholdInterrupt, threshold)) {
        p.batteryThresholdInterrupt = threshold;
    }
    return p;
}

// V2 scheme: combined payload per transfer-mode subtype. The tandem PART1-3
// byte codes are not fully pinned in the decompiled app (jadx mangled them),
// so the probe tries the plausible range.
inline std::optional<UpdateParams> queryUpdateParamsV2(SonyProtocolSession& session) {
    constexpr uint8_t kSubtypes[] = {0x02, 0x04, 0x05, 0x06, 0x07, 0x10, 0x11, 0x12, 0x13};
    for (const uint8_t subtype : kSubtypes) {
        try {
            // GET: 36 <subtype> -> RET: 37 <subtype> <length-prefixed fields>
            auto resp = session.sendAndAwaitResponse(
                SonyFrame{ .type = DataType::DataMdr,
                           .payload = {static_cast<uint8_t>(UpdateOpcode::GetParam), subtype} },
                static_cast<uint8_t>(UpdateOpcode::RetParam),
                subtype,
                std::chrono::milliseconds(1000)
            );
            if (resp.payload.size() < 3) {
                continue;
            }
            UpdateParams p;
            size_t i = 2;
            if (!readLengthPrefixedString(resp.payload, i, p.categoryId)) {
                continue;
            }
            if (!readLengthPrefixedString(resp.payload, i, p.serviceId)) {
                continue;
            }
            if (!readLengthPrefixedString(resp.payload, i, p.nationCode)) {
                continue;
            }
            if (!readLengthPrefixedString(resp.payload, i, p.language)) {
                continue;
            }
            readLengthPrefixedString(resp.payload, i, p.serialNumber);
            if (i + 2 <= resp.payload.size()) {
                p.batteryThreshold = resp.payload[i++];
                p.batteryThresholdInterrupt = resp.payload[i++];
                readLengthPrefixedString(resp.payload, i, p.uniqueId);
            }
            if (!p.categoryId.empty() && !p.serviceId.empty() && isPrintableAscii(p.categoryId) &&
                isPrintableAscii(p.serviceId)) {
                return p;
            }
        } catch (const SonyException&) {
            continue;
        }
    }
    return std::nullopt;
}

} // namespace sony::protocol::detail