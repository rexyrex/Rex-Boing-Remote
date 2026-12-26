import Foundation

/// What an agent's commands print: one JSON object (PROTOCOL.md).
struct AgentReply: Decodable {
    var ok: Bool
    var error: String?
    var message: String?
    var details: [String: String]?

    /// The last line of output that parses as one.
    static func last(in output: String) -> AgentReply? {
        for line in output.split(separator: "\n").reversed() {
            if let parsed = try? JSONDecoder().decode(AgentReply.self, from: Data(line.utf8)) { return parsed }
        }
        return nil
    }
}

/// The background agent of a Mac server after an update.
///
/// The agent being replaced is the one that restarts it, and up to 0.5.1 it
/// did so with `launchctl kickstart`: launchd kills the new binary as an
/// impostor, and history stops until the next login there, although the
/// reply says "restarted". So the new agent is asked whether it runs.
enum BackgroundService {
    /// Starts the background agent again if the update left it stopped.
    /// Returns what to tell the user when that failed, otherwise nil. `run`
    /// sends one command to the server's agent.
    static func ensureRunning(
        after update: AgentReply, os: String, run: (String) async -> Run.Result
    ) async -> String? {
        guard os == "darwin", update.details?["service"] == "restarted" else { return nil }
        let status = AgentReply.last(in: await run("retention").stdout)
        guard status?.details?["running"] == "no" else { return nil }
        if AgentReply.last(in: await run("install-service").stdout)?.ok == true { return nil }
        return "Its background history didn't start again: it will at the next login there, or when you run "
            + "~/.local/share/rex-boing-remote/rex-boing-agent install-service on it."
    }
}
