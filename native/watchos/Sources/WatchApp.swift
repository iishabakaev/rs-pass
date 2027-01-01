import SwiftUI

@main
struct WatchApp: App {
    var body: some Scene {
        WindowGroup {
            GeneratorView()
        }
    }
}

private struct GeneratorView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.isLuminanceReduced) private var luminanceReduced
    @State private var count = 6
    @State private var phrase: Phrase?
    @State private var failed = false
    @State private var showingAbout = false

    private var interactive: Bool { scenePhase == .active && !luminanceReduced }

    var body: some View {
        Group {
            if interactive, let phrase {
                phraseView(phrase)
            } else {
                form
            }
        }
        .onChange(of: interactive) { _, active in
            if !active { phrase = nil }
        }
        .task(id: phrase?.id) {
            guard let id = phrase?.id else { return }
            guard (try? await Task.sleep(for: .seconds(60))) != nil else { return }
            if phrase?.id == id { phrase = nil }
        }
    }

    private var form: some View {
        ScrollView {
            VStack(spacing: 10) {
                Text("Passphrase").font(.headline)
                Stepper(value: $count, in: 5...8) {
                    Text("Words: \(count)")
                }
                Button("Generate passphrase", action: generate)
                    .buttonStyle(.borderedProminent)
                    .disabled(!interactive)
                if failed {
                    Text("Word list unavailable").font(.footnote)
                }
                Button("About") { showingAbout = true }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
            }
        }
        .sheet(isPresented: $showingAbout) {
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    Text("EFF Large Wordlist").font(.headline)
                    Text("Electronic Frontier Foundation")
                    Text(verbatim: "eff.org/dice")
                    Text(verbatim: "CC BY 3.0 US")
                    Text(verbatim: "creativecommons.org/licenses/by/3.0/us/")
                }
                .font(.footnote)
            }
        }
    }

    private func phraseView(_ phrase: Phrase) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 5) {
                ForEach(phrase.words.indices, id: \.self) { index in
                    Text("\(index + 1). \(phrase.words[index])")
                        .privacySensitive()
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                Button("Hide") { self.phrase = nil }
            }
        }
    }

    private func generate() {
        guard interactive else { return }
        do {
            let words = try WatchGenerator.loadWords()
            phrase = Phrase(words: WatchGenerator.generate(count: count, from: words))
            failed = false
        } catch {
            failed = true
        }
    }
}

private struct Phrase {
    let id = UUID()
    let words: [Substring]
}
