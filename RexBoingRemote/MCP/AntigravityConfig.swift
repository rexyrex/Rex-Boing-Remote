import Foundation

/// Google Antigravity's MCP servers. Antigravity has no command that adds
/// one, as `claude mcp add` and `codex mcp add` do: it reads
/// `~/.gemini/config/mcp_config.json` when it starts, a JSON object whose
/// `mcpServers` maps each name to `{"command", "args"}`, as Claude Desktop's
/// file does. (Antigravity 1 read `~/.gemini/antigravity/mcp_config.json`;
/// Antigravity 2 does not.)
///
/// Settings shows the entry to copy, and adds it when asked: the file is
/// read, this one entry is set, everything else in it is kept, and the
/// result replaces the file in one step. A file that is not a JSON object is
/// never written. Nothing here runs unless Settings is open on AI agents.
enum AntigravityConfig {
    /// The file as Settings names it.
    static let displayPath = "~/.gemini/config/mcp_config.json"

    static var fileURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".gemini/config/mcp_config.json")
    }

    struct Failure: Error, CustomStringConvertible, Equatable, Sendable {
        var description: String
        init(_ description: String) { self.description = description }
    }

    /// One server's entry.
    struct Server: Equatable, Sendable {
        var name: String
        var command: String
        var args: [String]

        /// The file as it would be with only this server in it, laid out as
        /// Antigravity's own documentation lays it out: what Copy copies.
        var snippet: String {
            func quoted(_ text: String) -> String { JSONValue.string(text).serializedString() }
            return """
            {
              "mcpServers": {
                \(quoted(name)): {
                  "command": \(quoted(command)),
                  "args": [\(args.map(quoted).joined(separator: ", "))]
                }
              }
            }
            """
        }

        /// Whether an entry runs this server: the same executable, with these
        /// arguments among its own. Options someone added to it themselves,
        /// such as `--no-launch`, still leave it this server.
        func isRun(by entry: JSONValue) -> Bool {
            guard let given = entry["command"]?.stringValue, Self.samePath(given, command) else { return false }
            let arguments = entry["args"]?.arrayValue?.compactMap(\.stringValue) ?? []
            return arguments.first == args.first && args.allSatisfy(arguments.contains)
        }

        private static func samePath(_ a: String, _ b: String) -> Bool {
            a == b || URL(fileURLWithPath: a).resolvingSymlinksInPath().path
                == URL(fileURLWithPath: b).resolvingSymlinksInPath().path
        }
    }

    enum State: Equatable, Sendable {
        /// No entry by this name, or no file yet.
        case missing
        /// An entry by this name runs this server.
        case added
        /// An entry by this name runs something else: another copy, most often.
        case elsewhere(command: String)
        /// The file is there but is not a JSON object that can be added to.
        /// It is left alone.
        case unreadable(Failure)
    }

    static func state(of server: Server, at url: URL = fileURL) -> State {
        let root: [String: JSONValue]?
        do {
            root = try read(url.resolvingSymlinksInPath())
        } catch {
            return .unreadable(error as? Failure ?? Failure("\(error)"))
        }
        guard let entry = root?["mcpServers"]?[server.name] else { return .missing }
        if server.isRun(by: entry) { return .added }
        return .elsewhere(command: entry["command"]?.stringValue ?? entry["url"]?.stringValue ?? "something else")
    }

    /// Sets this server's entry and keeps everything else: the other servers,
    /// any other keys, and the entry's own settings beyond its command and
    /// arguments (`env`, `disabled`). A file linked from elsewhere (a dotfiles
    /// repository) is written where the link points, so it stays linked.
    static func add(_ server: Server, at url: URL = fileURL) throws {
        let target = url.resolvingSymlinksInPath()
        var root = try read(target) ?? [:]
        var servers = root["mcpServers"]?.objectValue ?? [:]
        var entry = servers[server.name]?.objectValue ?? [:]
        // A stdio entry has no address; one left behind would be ambiguous.
        entry["url"] = nil
        entry["serverUrl"] = nil
        entry["command"] = .string(server.command)
        entry["args"] = .array(server.args.map(JSONValue.string))
        servers[server.name] = .object(entry)
        root["mcpServers"] = .object(servers)
        try write(Data((render(.object(root), indent: 0) + "\n").utf8), to: target)
    }

    // MARK: - Reading

    /// The file's top-level object, or nil when there is no file. An empty
    /// file, which Antigravity itself leaves behind, is an empty object.
    static func read(_ url: URL) throws -> [String: JSONValue]? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw Failure("can't be read (\(error.localizedDescription))")
        }
        if data.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0A || $0 == 0x0D }) { return [:] }
        guard let value = try? JSONValue.parse(data), case .object(let root) = value else {
            throw Failure("isn't a JSON object")
        }
        switch root["mcpServers"] {
        case nil, .null?, .object?: return root
        default: throw Failure("has an mcpServers that isn't an object")
        }
    }

    // MARK: - Writing

    /// Writes beside the file, then renames over it, so Antigravity never
    /// reads half a file and a failed write leaves the old one whole. The new
    /// file keeps the old one's permissions from the start: other servers'
    /// entries can carry keys in `env`.
    private static func write(_ data: Data, to url: URL) throws {
        let manager = FileManager.default
        let directory = url.deletingLastPathComponent()
        do {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true)
        } catch {
            throw Failure("couldn't create \(directory.path) (\(error.localizedDescription))")
        }
        let mode = (try? manager.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber)?.uint16Value ?? 0o644
        let temporary = directory.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let descriptor = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Failure(String(cString: strerror(errno))) }
        var failure: String?
        if fchmod(descriptor, mode_t(mode & 0o7777)) != 0 { failure = String(cString: strerror(errno)) }
        if failure == nil {
            data.withUnsafeBytes { buffer in
                var offset = 0
                while offset < buffer.count {
                    let written = Darwin.write(descriptor, buffer.baseAddress! + offset, buffer.count - offset)
                    if written < 0 {
                        if errno == EINTR { continue }
                        failure = String(cString: strerror(errno))
                        return
                    }
                    offset += written
                }
            }
        }
        if failure == nil, fsync(descriptor) != 0 { failure = String(cString: strerror(errno)) }
        close(descriptor)
        if failure == nil, rename(temporary.path, url.path) != 0 { failure = String(cString: strerror(errno)) }
        if let failure {
            unlink(temporary.path)
            throw Failure(failure)
        }
    }

    /// Pretty JSON in the layout these files are written in by hand: two
    /// spaces, an entry's command first and then its arguments, the other
    /// keys sorted, and a list of plain values on one line.
    static func render(_ value: JSONValue, indent: Int) -> String {
        let inner = String(repeating: "  ", count: indent + 1)
        let outer = String(repeating: "  ", count: indent)
        switch value {
        case .object(let object) where !object.isEmpty:
            let lines = object.keys.sorted(by: keyOrder).map { key in
                inner + JSONValue.string(key).serializedString() + ": " + render(object[key]!, indent: indent + 1)
            }
            return "{\n" + lines.joined(separator: ",\n") + "\n" + outer + "}"
        case .array(let values) where !values.isEmpty:
            if values.allSatisfy(\.isScalar) {
                return "[" + values.map { $0.serializedString() }.joined(separator: ", ") + "]"
            }
            return "[\n" + values.map { inner + render($0, indent: indent + 1) }.joined(separator: ",\n") + "\n" + outer + "]"
        default:
            return value.serializedString()
        }
    }

    private static func keyOrder(_ a: String, _ b: String) -> Bool {
        let leading = ["command", "args", "env"]
        switch (leading.firstIndex(of: a), leading.firstIndex(of: b)) {
        case let (x?, y?): return x < y
        case (_?, nil): return true
        case (nil, _?): return false
        case (nil, nil): return a < b
        }
    }
}

/// Claude Desktop's MCP servers. Like Antigravity it has no command that
/// adds one and reads a file when it starts: `claude_desktop_config.json` in
/// its Application Support folder, whose `mcpServers` object has the same
/// shape beside Claude Desktop's own settings. So the same entry goes in,
/// by the same reading and writing (`AntigravityConfig.state(of:at:)` and
/// `add(_:at:)`), and everything else in the file is kept.
enum ClaudeDesktopConfig {
    /// The file as Settings names it.
    static let displayPath = "~/Library/Application Support/Claude/claude_desktop_config.json"

    static var fileURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Claude/claude_desktop_config.json")
    }
}

private extension JSONValue {
    var isScalar: Bool {
        switch self {
        case .array, .object: return false
        default: return true
        }
    }
}
