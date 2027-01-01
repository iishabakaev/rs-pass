import Foundation

enum WatchGenerator {
    enum Failure: Error { case wordListUnavailable }

    static func loadWords() throws -> [Substring] {
        guard let url = Bundle.main.url(forResource: "eff_large_wordlist", withExtension: "txt"),
              let source = try? String(contentsOf: url, encoding: .utf8) else {
            throw Failure.wordListUnavailable
        }
        let words = source.split(whereSeparator: \.isNewline)
        guard words.count == 7_776 else { throw Failure.wordListUnavailable }
        return words
    }

    static func generate(count: Int, from words: [Substring]) -> [Substring] {
        // Swift's default random number generator obtains randomness from the operating system.
        (0..<count).map { _ in words[Int.random(in: words.indices)] }
    }
}
