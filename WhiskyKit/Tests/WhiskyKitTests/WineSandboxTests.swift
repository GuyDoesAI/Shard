//
//  WineSandboxTests.swift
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

@testable import WhiskyKit
import XCTest

/// Runs the real launcher and profile with `/bin/bash` standing in for Wine,
/// so each test is an actual attempt to get out of the sandbox.
final class WineSandboxTests: XCTestCase {
    private var base: URL!
    private var bottle: URL!
    private var outside: URL!
    private var isolation: URL!

    override func setUpWithError() throws {
        base = FileManager.default.temporaryDirectory.appending(path: "sandbox test \(UUID().uuidString)")
        bottle = base.appending(path: "bottle")
        outside = base.appending(path: "outside")
        isolation = base.appending(path: "isolation")
        let runtime = base.appending(path: "runtime")
        for folder in [bottle!, outside!, runtime] {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        }
        try "secret".write(to: outside.appending(path: "secret"), atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(
            atPath: runtime.appending(path: "wine").path, withDestinationPath: "/bin/bash"
        )
        // `/bin` takes the place of the runtime folder, so bash may start.
        try WineSandbox.install(
            into: isolation, runtimeBin: runtime, readOnly: [URL(filePath: "/bin"), URL(filePath: "/bin")]
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: launcher.path))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: base)
    }

    private var launcher: URL {
        isolation.appending(path: "launch/bin/wine")
    }

    @discardableResult
    private func run(_ script: String, _ arguments: [String] = []) throws -> (status: Int32, output: String) {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = launcher
        process.arguments = ["-c", script, "bash"] + arguments
        process.environment = ["WINEPREFIX": bottle.path]
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    private var secretPath: String {
        WineSandbox.realPath(outside) + "/secret"
    }

    func testBottleIsWritable() throws {
        let result = try run("echo ok > \"$WINEPREFIX/file\" && echo \"$(< \"$WINEPREFIX/file\")\"")
        XCTAssertEqual(result.status, 0, result.output)
        XCTAssertTrue(result.output.contains("ok"), result.output)
    }

    func testCannotWriteOutsideTheBottle() throws {
        let target = WineSandbox.realPath(outside) + "/planted"
        XCTAssertNotEqual(try run("echo x > \"$1\"", [target]).status, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: target))
    }

    func testCannotReadOutsideTheBottle() throws {
        // Passed inside the script, so it is not an argument that grants access.
        let result = try run("echo \"$(< '\(secretPath)')\"")
        XCTAssertFalse(result.output.contains("secret\n"), result.output)
        XCTAssertTrue(result.output.contains("not permitted"), result.output)
    }

    func testCannotStartMacPrograms() throws {
        XCTAssertNotEqual(try run("/usr/bin/true").status, 0)
    }

    func testNetworkIsBlockedUnlessAllowed() throws {
        let connect = "echo > /dev/tcp/127.0.0.1/9"
        XCTAssertTrue(try run(connect).output.contains("not permitted"))
        try WineSandbox.setMode(.network, forPrefix: bottle, root: isolation)
        XCTAssertFalse(try run(connect).output.contains("not permitted"))
    }

    func testCannotEditFilesTheAppTrusts() throws {
        XCTAssertNotEqual(try run("echo x > \"$WINEPREFIX/Metadata.plist\"").status, 0)
    }

    func testCannotTurnItselfOff() throws {
        let file = WineSandbox.realPath(isolation) + "/modes/" + WineSandbox.key(forPrefix: bottle)
        XCTAssertNotEqual(try run("echo off > '\(file)'").status, 0)
        XCTAssertEqual(WineSandbox.mode(forPrefix: bottle, root: isolation), .offline)
    }

    func testOffModeIsNotContained() throws {
        try WineSandbox.setMode(.off, forPrefix: bottle, root: isolation)
        XCTAssertTrue(try run("echo \"$(< '\(secretPath)')\"").output.contains("secret"))
    }

    func testSystemFilesAreNotRecordedAsGrants() throws {
        try run("true", ["/usr/bin/true"])
        let grants = isolation.appending(path: "grants/\(WineSandbox.key(forPrefix: bottle))")
        XCTAssertFalse(FileManager.default.fileExists(atPath: grants.path))
    }

    func testHiddenFoldersAreNeverGranted() throws {
        let hidden = outside.appending(path: ".ssh")
        try FileManager.default.createDirectory(at: hidden, withIntermediateDirectories: true)
        try "secret".write(to: hidden.appending(path: "key"), atomically: true, encoding: .utf8)
        let result = try run("echo \"$(< \"$1\")\"", [WineSandbox.realPath(hidden) + "/key"])
        XCTAssertFalse(result.output.contains("secret\n"), result.output)
    }

    func testAnOpenedFileIsReadableButNotWritable() throws {
        XCTAssertTrue(try run("echo \"$(< \"$1\")\"", [secretPath]).output.contains("secret"))
        XCTAssertNotEqual(try run("echo x > \"$1\"", [secretPath]).status, 0)
    }
}
