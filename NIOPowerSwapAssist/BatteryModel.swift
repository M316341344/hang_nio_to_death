import Foundation

/// The upstream platforms this client can talk to. NIO and ONVO (Alps) share
/// the swap network but differ in hosts, signing digest, and response
/// encryption, so a single vehicle only ever maps to one brand.
enum VehicleBrand: String, Sendable, Equatable {
    case nio
    case onvo
    case unknown

    var displayLabel: String {
        switch self {
        case .nio: return "蔚来 NIO"
        case .onvo: return "乐道 ONVO"
        case .unknown: return "智能电动车"
        }
    }

    var fallbackVehicleTitle: String {
        switch self {
        case .onvo: return "我的乐道"
        // Unknown keeps the NIO-first identity of this client.
        case .nio, .unknown: return "我的蔚来"
        }
    }

    var modelNamePrefix: String {
        switch self {
        case .onvo: return "乐道"
        case .nio, .unknown: return "NIO"
        }
    }

    /// Mirrors the Android `VehicleDashboardMapper.detectBrand` heuristic: ONVO
    /// models are L60/L90 (or carry an `onvo`/`alps` marker), everything else
    /// with a known model is NIO.
    static func detect(modelType: String?, displayName: String?) -> VehicleBrand {
        let model = (modelType ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let name = (displayName ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if model.hasPrefix("l60") || model.hasPrefix("l90")
            || model.contains("onvo") || model.contains("alps")
            || name.contains("乐道") || name.contains("onvo") {
            return .onvo
        }
        if !model.isEmpty || name.contains("蔚来") || name.contains("nio") {
            return .nio
        }
        return .unknown
    }
}

/// Battery capacities differ by brand: NIO ships 70/75/100/102/150 kWh packs,
/// ONVO ships 60/85 kWh. Both brands share one filter list so a station that
/// serves either can be inspected without switching modes.
enum BatteryTierCatalog {
    static let allTypes = "全部"

    static let filterOptions: [String] = [
        allTypes,
        "60 kWh",
        "85 kWh",
        "70 kWh",
        "75 kWh",
        "70/75 kWh",
        "100 kWh",
        "102 kWh",
        "150 kWh"
    ]

    private static let priority: [String: Int] = [
        "60 kWh": 0,
        "85 kWh": 1,
        "70 kWh": 2,
        "75 kWh": 3,
        "70/75 kWh": 4,
        "100 kWh": 5,
        "102 kWh": 6,
        "150 kWh": 7
    ]

    static func sortRank(_ name: String) -> Int {
        priority[name] ?? 99
    }

    /// Label for a numeric capacity reported by the backend readiness payload.
    /// Rounds to the nearest whole kWh so "60.0" and "85" both group cleanly.
    static func label(capacityKwh: Double?) -> String {
        guard let capacity = capacityKwh, capacity.isFinite, capacity > 0 else {
            return "其他电池"
        }
        return "\(Int(capacity.rounded())) kWh"
    }

    /// Groups a free-form upstream description ("标准续航电池包（60kWh）") into
    /// one of the filter labels. Unknown descriptions are returned unchanged.
    static func groupName(forBatteryType raw: String) -> String {
        let normalized = raw
            .lowercased()
            .replacingOccurrences(of: " ", with: "")
        if normalized.contains("70/75") || normalized.contains("70-75") {
            return "70/75 kWh"
        }
        if normalized.contains("150") { return "150 kWh" }
        if normalized.contains("102") { return "102 kWh" }
        if normalized.contains("100") { return "100 kWh" }
        if normalized.contains("85") { return "85 kWh" }
        if normalized.contains("75") { return "75 kWh" }
        if normalized.contains("60") { return "60 kWh" }
        if normalized.contains("70") { return "70 kWh" }
        return raw.isEmpty ? "其他电池" : raw
    }
}

enum StationSignHash: Sendable, Equatable {
    case md5
    case sha256

    /// Non-MD5 digests are announced in the query so the upstream verifier can
    /// pick the same algorithm (mirrors `backend/src/brand.rs`).
    var queryItem: (name: String, value: String)? {
        switch self {
        case .md5: return nil
        case .sha256: return ("hash_type", "sha256")
        }
    }
}

/// One brand's station detail endpoint: host, path, station-ID namespace,
/// signing digest/salt, and the AES key pair used to read the encrypted
/// response. Values mirror `backend/src/brand.rs`.
struct StationAPIProfile: Sendable {
    let brand: VehicleBrand
    let host: String
    let pathPrefix: String
    let stationIDPrefixes: [String]
    let signHash: StationSignHash
    /// `nil` when the salt is not distributed with the client. ONVO's salt lives
    /// only in the self-hosted backend (`NIO_SIGNING_SALT`), so a direct ONVO
    /// request cannot be re-signed on device and must go through that backend.
    let signingSalt: String?
    /// Raw ASCII protocol constants for the encrypted response body.
    let responseKey: String
    let responseIV: String

    static let nio = StationAPIProfile(
        brand: .nio,
        host: "app.nio.com",
        pathPrefix: "/nio/app/bff/map/resources/v1/swap/",
        stationIDPrefixes: ["PS-NIO-"],
        signHash: .md5,
        signingSalt: "2bc9b00fdcf8f7ded6d77afdd7077e79",
        responseKey: "kc1$[41_fpqxeg70",
        responseIV: "g3QNdti5qCEoFVCj"
    )

    /// ONVO stations are served from the Alps host. They live in the same swap
    /// network, so `PS-NIO-` identifiers remain valid alongside `PS-ONVO-`.
    static let onvo = StationAPIProfile(
        brand: .onvo,
        host: "app-alps.nio.com",
        pathPrefix: "/alps/app/bff/map/resources/v1/swap/",
        stationIDPrefixes: ["PS-ONVO-", "PS-NIO-"],
        signHash: .sha256,
        signingSalt: nil,
        responseKey: "dx5$[q2_g89m$]x6",
        responseIV: "pdldqkq0squnOcvb"
    )

    static let all: [StationAPIProfile] = [.nio, .onvo]

    func matches(_ url: URL) -> Bool {
        url.host?.lowercased() == host && url.path.hasPrefix(pathPrefix)
    }

    static func profile(for url: URL?) -> StationAPIProfile? {
        guard let url else { return nil }
        return all.first { $0.matches(url) }
    }

    func stationID(from url: URL?) -> String? {
        guard let url, matches(url) else { return nil }
        let suffix = url.path.dropFirst(pathPrefix.count)
        guard let stationID = suffix.split(separator: "/").first.map(String.init),
              isValidStationID(stationID) else { return nil }
        return stationID
    }

    /// Station identifiers are `PS-<namespace>-<id>`; only ASCII letters,
    /// digits, `-`, and `_` may appear so a captured request can never be
    /// redirected to another path.
    func isValidStationID(_ value: String) -> Bool {
        guard value.count > (stationIDPrefixes.map(\.count).min() ?? 8),
              value.count <= 128,
              ownsStationID(value) else { return false }
        return value.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "_"
        }
    }

    /// Whether the ID belongs to this brand's station namespace.
    func ownsStationID(_ value: String) -> Bool {
        stationIDPrefixes.contains { value.hasPrefix($0) }
    }
}

extension VehicleBrand {
    /// NIO unless the brand is explicitly ONVO; unknown vehicles keep the
    /// NIO-first defaults of this client.
    var stationAPIProfile: StationAPIProfile {
        self == .onvo ? .onvo : .nio
    }
}

struct BatteryModel: Identifiable, Hashable {
    enum Status: String {
        case occupied = "使用中"
        case ready = "可换电"
        case charging = "充电中"
    }

    let id: String
    let chargingProgress: Double
    let batteryType: String
    let chargingRemainingMinutes: Int?
    let isOccupied: Bool
    let manufactureDate: String?
    let slotID: Int

    var status: Status {
        if isOccupied { return .occupied }
        return chargingProgress >= 92 ? .ready : .charging
    }

    var progressFraction: Double {
        min(max(chargingProgress / 100, 0), 1)
    }

    var progressText: String {
        "\(Int(chargingProgress.rounded()))%"
    }

    var groupName: String {
        BatteryTierCatalog.groupName(forBatteryType: batteryType)
    }
}

struct FeeItem: Hashable, Identifiable {
    var id: String { "\(name)-\(unit)" }
    let type: String?
    let name: String
    let fee: String
    let unit: String
    let currency: String

    init(type: String? = nil, name: String, fee: String, unit: String, currency: String) {
        self.type = type
        self.name = name
        self.fee = fee
        self.unit = unit
        self.currency = currency
    }

    var isTotal: Bool {
        if type?.lowercased().contains("total_fee") == true { return true }
        let normalizedName = name
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: " ", with: "")
            .lowercased()
        return normalizedName == "合计"
            || normalizedName == "总计"
            || normalizedName.contains("总费用")
            || normalizedName == "total"
            || normalizedName == "totalfee"
    }
}

struct FeePeriod: Hashable, Identifiable {
    let timePeriod: String
    let fees: [FeeItem]

    var id: String { timePeriod }

    var startMinute: Int? { Self.minute(from: timePeriod, at: 0) }
    var endMinute: Int? { Self.minute(from: timePeriod, at: 1) }

    var totalItem: FeeItem? {
        fees.first(where: \.isTotal)
    }

    var componentFees: [FeeItem] {
        fees.filter { !$0.isTotal }
    }

    var total: Double? {
        if let explicitTotal = totalItem.flatMap({ Double($0.fee) }) {
            return explicitTotal
        }
        let values = componentFees.compactMap { Double($0.fee) }
        return values.isEmpty ? nil : values.reduce(0, +)
    }

    var currency: String {
        totalItem?.currency ?? componentFees.first?.currency ?? "¥"
    }

    var unit: String {
        totalItem?.unit ?? componentFees.first?.unit ?? ""
    }

    func contains(minute: Int) -> Bool {
        guard let startMinute, let endMinute else { return false }
        if endMinute > startMinute {
            return minute >= startMinute && minute < endMinute
        }
        return minute >= startMinute || minute < endMinute
    }

    private static func minute(from period: String, at index: Int) -> Int? {
        let parts = period.split(separator: "-", maxSplits: 1).map(String.init)
        guard parts.indices.contains(index) else { return nil }
        let time = parts[index].trimmingCharacters(in: .whitespacesAndNewlines)
        let components = time.split(separator: ":", maxSplits: 1)
        guard components.count == 2,
              let hour = Int(components[0]),
              let minute = Int(components[1]),
              (0...24).contains(hour),
              (0...59).contains(minute),
              hour < 24 || minute == 0 else { return nil }
        return hour * 60 + minute
    }
}

struct FeeInfo: Hashable {
    let currentFees: [FeeItem]
    let periods: [FeePeriod]
    let notices: [String]

    init(currentFees: [FeeItem], periods: [FeePeriod] = [], notices: [String] = []) {
        self.currentFees = currentFees
        self.periods = periods.sorted { ($0.startMinute ?? Int.max) < ($1.startMinute ?? Int.max) }
        self.notices = notices
    }

    var totalItem: FeeItem? {
        currentFees.first(where: \.isTotal)
    }

    var componentFees: [FeeItem] {
        currentFees.filter { !$0.isTotal }
    }

    var total: Double? {
        if let explicitTotal = totalItem.flatMap({ Double($0.fee) }) {
            return explicitTotal
        }

        let values = componentFees.compactMap { Double($0.fee) }
        guard !values.isEmpty else { return nil }
        return values.reduce(0, +)
    }

    var totalCurrency: String {
        totalItem?.currency ?? componentFees.first?.currency ?? "¥"
    }

    var totalUnit: String {
        totalItem?.unit ?? componentFees.first?.unit ?? ""
    }

    func period(atMinute minute: Int) -> FeePeriod? {
        periods.first { $0.contains(minute: minute) }
    }

    func nextPeriod(after period: FeePeriod) -> FeePeriod? {
        guard periods.count > 1,
              let index = periods.firstIndex(where: { $0.id == period.id }) else { return nil }
        return periods[(index + 1) % periods.count]
    }
}

struct SwapStationSnapshot: Hashable {
    let batteries: [BatteryModel]
    let feeInfo: FeeInfo?
    let serviceState: StationServiceState?

    init(batteries: [BatteryModel], feeInfo: FeeInfo?, serviceState: StationServiceState? = nil) {
        self.batteries = batteries
        self.feeInfo = feeInfo
        self.serviceState = serviceState
    }
}

struct StationServiceState: Hashable {
    let isScannable: Bool?
    let statusText: String?
    let notification: String?

    var allowsSwap: Bool {
        isScannable != false && statusText == nil
    }
}

extension BatteryModel {
    static let sampleData: [BatteryModel] = [
        BatteryModel(id: "P007-sample-1", chargingProgress: 100, batteryType: "70 kWh", chargingRemainingMinutes: nil, isOccupied: true, manufactureDate: "2025-01", slotID: 1),
        BatteryModel(id: "P007-sample-2", chargingProgress: 100, batteryType: "75 kWh", chargingRemainingMinutes: nil, isOccupied: false, manufactureDate: "2025-01", slotID: 2),
        BatteryModel(id: "P010-sample-3", chargingProgress: 80, batteryType: "100 kWh", chargingRemainingMinutes: 15, isOccupied: false, manufactureDate: "2025-01", slotID: 3)
    ]
}
