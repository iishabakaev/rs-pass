import SwiftUI
import WidgetKit

@main
struct VaultShortcut: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "VaultShortcut", provider: ShortcutTimeline()) { _ in
            ShortcutView()
        }
        .configurationDisplayName("rs-pass")
        .description("Open the rs-pass Generator.")
        .supportedFamilies([.systemSmall, .accessoryCircular, .accessoryRectangular])
    }
}

private struct ShortcutEntry: TimelineEntry {
    let date: Date
}

private struct ShortcutTimeline: TimelineProvider {
    func placeholder(in context: Context) -> ShortcutEntry {
        ShortcutEntry(date: .now)
    }

    func getSnapshot(in context: Context, completion: @escaping (ShortcutEntry) -> Void) {
        completion(placeholder(in: context))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<ShortcutEntry>) -> Void) {
        completion(Timeline(entries: [placeholder(in: context)], policy: .never))
    }
}

private struct ShortcutView: View {
    @Environment(\.widgetFamily) private var family

    private let destination = URL(string: "rs-pass://generator")!

    var body: some View {
        Group {
            switch family {
            case .accessoryCircular:
                ZStack {
                    AccessoryWidgetBackground()
                    wand.font(.title2)
                }
            case .accessoryRectangular:
                Label("Generator", systemImage: "wand.and.stars").font(.headline)
            default:
                VStack(spacing: 10) {
                    wand.font(.largeTitle).foregroundStyle(.tint).widgetAccentable()
                    Text("Generator").font(.headline)
                }
            }
        }
        .accessibilityLabel(Text("Open the rs-pass Generator."))
        .containerBackground(for: .widget) { Color.clear }
        .widgetURL(destination)
    }

    private var wand: Image {
        Image(systemName: "wand.and.stars")
    }
}
