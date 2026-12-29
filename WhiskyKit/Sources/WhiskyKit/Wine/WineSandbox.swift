//
//  WineSandbox.swift
//  Whisky
//
//  This file is part of Whisky.
//
//  Whisky is free software: you can redistribute it and/or modify it under the terms
//  of the GNU General Public License as published by the Free Software Foundation,
//  either version 3 of the License, or (at your option) any later version.
//
//  Whisky is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
//  without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
//  See the GNU General Public License for more details.
//
//  You should have received a copy of the GNU General Public License along with Whisky.
//  If not, see https://www.gnu.org/licenses/.
//

import CryptoKit
import Foundation
import os.log

private let logger = Logger(subsystem: Bundle.whiskyBundleIdentifier, category: "WineSandbox")

/// Contains Windows programs with a macOS sandbox profile.
///
/// Wine is not a security boundary: a Windows program can open any file the
/// user can, through the `Z:` drive or by making macOS system calls itself.
/// So every `wine` and `wineserver` the app starts goes through a launcher
/// script in ``binFolder``, which wraps the real binary in `sandbox-exec`.
/// `wineserver` has to be wrapped too, because it opens files on behalf of the
/// programs connected to it.
///
/// A contained bottle can write only to itself, read only itself, the runtime
/// and the folders of programs the user launched, start no macOS programs, and
/// has no network unless the user allows it.
///
/// The per-bottle choice and the read grants live in ``root``, which no
/// contained process can write. Keeping them in the bottle's own settings would
/// let a program inside the bottle switch its containment off.
///
/// This narrows what a hostile program can reach. It is not a virtual machine:
/// macOS services not listed in the profile remain reachable.
public enum WineSandbox {
    public enum Mode: String, CaseIterable, Sendable {
        /// Contained, without network. The default.
        case offline
        /// Contained, with network access (online games and store launchers).
        case network
        /// Not contained: the program has all of the user's access.
        case off
    }

    static var root: URL {
        WhiskyWineInstaller.applicationFolder.appending(path: "Isolation")
    }

    /// Holds the `wine`, `wine64`, `wineloader` and `wineserver` launchers.
    public static var binFolder: URL {
        prepared.appending(path: "launch").appending(path: "bin")
    }

    /// The folder to hand to code that expects a Wine root containing `bin/`.
    public static var launcherRoot: URL {
        binFolder.deletingLastPathComponent()
    }

    /// Writes the profile and launchers once per process, so an app update
    /// always replaces the previous version's copies.
    private static let prepared: URL = {
        let folder = root
        do {
            try install(
                into: folder,
                runtimeBin: WhiskyWineInstaller.binFolder,
                readOnly: [WhiskyWineInstaller.libraryFolder, Bundle.main.bundleURL]
            )
        } catch {
            // Without launchers Wine fails to start, which is the safe failure.
            logger.error("Could not install the sandbox launchers: \(error.localizedDescription)")
        }
        return folder
    }()

    static func install(into folder: URL, runtimeBin: URL, readOnly: [URL]) throws {
        let fileManager = FileManager.default
        let bin = folder.appending(path: "launch").appending(path: "bin")
        for directory in [bin, folder.appending(path: "modes"), folder.appending(path: "grants")] {
            try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        }
        let profileURL = folder.appending(path: "shard.sb")
        try profile.write(to: profileURL, atomically: true, encoding: .utf8)

        let script = launcher
            .replacingOccurrences(of: "@ROOT@", with: quoted(realPath(folder)))
            .replacingOccurrences(of: "@RUNTIME_BIN@", with: quoted(realPath(runtimeBin)))
            .replacingOccurrences(of: "@LIBRARIES@", with: quoted(realPath(readOnly.first ?? runtimeBin)))
            .replacingOccurrences(of: "@APP@", with: quoted(realPath(readOnly.last ?? runtimeBin)))
        for name in ["wine", "wine64", "wineloader", "wineserver"] {
            let url = bin.appending(path: name)
            try script.write(to: url, atomically: true, encoding: .utf8)
            try fileManager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
        }
    }

    // MARK: - Per-bottle choice

    public static func mode(forPrefix prefix: URL, root folder: URL? = nil) -> Mode {
        let file = (folder ?? root).appending(path: "modes").appending(path: key(forPrefix: prefix))
        let text = (try? String(contentsOf: file, encoding: .utf8)) ?? ""
        return Mode(rawValue: text.trimmingCharacters(in: .whitespacesAndNewlines)) ?? .offline
    }

    /// Stores the choice. The caller must stop the bottle first: a running
    /// `wineserver` keeps the containment it was started with.
    public static func setMode(_ mode: Mode, forPrefix prefix: URL, root folder: URL? = nil) throws {
        let modes = (folder ?? root).appending(path: "modes")
        try FileManager.default.createDirectory(at: modes, withIntermediateDirectories: true)
        try mode.rawValue.write(
            to: modes.appending(path: key(forPrefix: prefix)), atomically: true, encoding: .utf8
        )
    }

    /// Must match the launcher: MD5 of the prefix's real path.
    static func key(forPrefix prefix: URL) -> String {
        Insecure.MD5.hash(data: Data(realPath(prefix).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Contained helper processes

    /// The `sandbox-exec` arguments that run a helper (the repack engine) and
    /// everything it starts in one offline sandbox.
    ///
    /// - Parameters:
    ///   - command: The executable followed by its arguments.
    ///   - writable: The only folder trees the helper may modify, at most two.
    ///   - readable: Further folder trees it may read, at most four.
    ///   - prefix: The Wine prefix it will use. Created if missing.
    public static func helperArguments(
        command: [String], writable: [URL], readable: [URL], prefix: URL
    ) throws -> [String] {
        try FileManager.default.createDirectory(at: prefix, withIntermediateDirectories: true)
        let server = try serverFolder(forPrefix: prefix)
        var parameters = [
            "NET": "0", "EXEC": "1",
            "PREFIX": realPath(prefix),
            "SERVER": server,
            "SERVERROOT": (server as NSString).deletingLastPathComponent,
            "METAL": metalCacheFolder()
        ]
        for index in 0 ..< 2 {
            parameters["W\(index)"] = index < writable.count ? realPath(writable[index]) : "/nonexistent"
        }
        for index in 0 ..< 12 {
            parameters["G\(index)"] = index < readable.count ? realPath(readable[index]) : "/nonexistent"
        }
        var arguments = ["-f", prepared.appending(path: "shard.sb").path(percentEncoded: false)]
        for (name, value) in parameters.sorted(by: { $0.key < $1.key }) {
            arguments += ["-D", "\(name)=\(value)"]
        }
        return arguments + command
    }

    /// Wine's per-prefix socket folder: `/tmp/.wine-<uid>/server-<dev>-<inode>`.
    private static func serverFolder(forPrefix prefix: URL) throws -> String {
        var info = stat()
        guard stat(prefix.path(percentEncoded: false), &info) == 0 else {
            throw CocoaError(.fileNoSuchFile)
        }
        let parent = "/private/tmp/.wine-\(getuid())"
        let server = parent + "/server-" + String(UInt64(info.st_dev), radix: 16)
            + "-" + String(UInt64(info.st_ino), radix: 16)
        for path in [parent, server] {
            try FileManager.default.createDirectory(
                atPath: path, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
            )
        }
        return server
    }

    private static func metalCacheFolder() -> String {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard confstr(_CS_DARWIN_USER_CACHE_DIR, &buffer, buffer.count) > 0 else { return "/nonexistent" }
        return realPath(URL(fileURLWithPath: String(cString: buffer)))
    }

    /// The path the sandbox sees: symlinks resolved, no trailing slash.
    static func realPath(_ url: URL) -> String {
        var path = url.path(percentEncoded: false)
        while path.count > 1, path.hasSuffix("/") {
            path.removeLast()
        }
        guard let resolved = realpath(path, nil) else { return path }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    private static func quoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
