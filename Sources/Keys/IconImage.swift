import CoreGraphics
import Foundation
import ImageIO
import SwiftUI
import UniformTypeIdentifiers

/// A picture used as an icon: a site's own (see SiteIcon) or one the person picked. It is kept in
/// the vault with what it belongs to, never in a cache of its own: a folder of site icons would
/// tell anyone which sites the vault holds.
///
/// Whatever arrives is untrusted. It is decoded once, on the way in, and only the drawing is kept:
/// always a PNG of `side` by `side`, without the file's metadata (a photo's place, say).
struct IconImage: Codable, Hashable {
    let png: Data
    /// The site it was downloaded from (see `SiteIcon.Site.name`); nil for a picture the person picked.
    var site: String?

    /// The width and height of every icon kept.
    static let side = 128
    /// More than a PNG of that size can take, even of pure noise.
    static let maximumStoredBytes = 128 * 1024

    /// What an image may be before it is drawn small.
    struct Limits {
        let bytes: Int
        /// The longest side, and the pixels in all: decoding takes four bytes for each.
        let side: Int
        let pixels: Int

        static let site = Limits(bytes: 1 << 20, side: 4_096, pixels: 16_000_000)
        /// Room for a photo straight from a phone.
        static let file = Limits(bytes: 40 << 20, side: 16_384, pixels: 50_000_000)
    }

    /// The formats read. SVG isn't one: it is a document with a parser of its own, not a picture.
    private static let formats: Set<String> = [
        UTType.png, .jpeg, .gif, .webP, .heic, .heif, .tiff, .bmp, .ico, .icns,
    ].reduce(into: []) { $0.insert($1.identifier) }
    /// An .ico holds the same icon in a few sizes; one with more than this isn't looked through.
    private static let maximumFrames = 32
    private static let minimumSide = 8

    /// `data` drawn as an icon, and the longest side it had. Throws `IconError` when it isn't a
    /// picture that can be used.
    static func make(from data: Data, limits: Limits, site: String? = nil) throws -> (icon: IconImage, side: Int) {
        guard data.count <= limits.bytes else { throw IconError.tooLarge }
        let reading = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(data as CFData, reading),
              let type = CGImageSourceGetType(source) as String?, formats.contains(type) else { throw IconError.notAnImage }
        // The size is read from the header, before anything is decoded: a small file can unpack
        // into gigabytes.
        var best: (index: Int, side: Int)?
        var tooLarge = false
        for index in 0..<min(CGImageSourceGetCount(source), maximumFrames) {
            guard let properties = CGImageSourceCopyPropertiesAtIndex(source, index, reading) as? [CFString: Any],
                  let width = properties[kCGImagePropertyPixelWidth] as? Int,
                  let height = properties[kCGImagePropertyPixelHeight] as? Int,
                  width >= minimumSide, height >= minimumSide else { continue }
            guard max(width, height) <= limits.side, width * height <= limits.pixels else {
                tooLarge = true
                continue
            }
            if max(width, height) > (best?.side ?? 0) { best = (index, max(width, height)) }
        }
        guard let best else { throw tooLarge ? IconError.tooLarge : IconError.notAnImage }
        let drawing = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            // A phone's photo is stored sideways, with a note saying so.
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: side * 2,
            kCGImageSourceShouldCache: false,
        ] as [CFString: Any] as CFDictionary
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, best.index, drawing),
              let png = redrawn(image) else { throw IconError.notAnImage }
        return (IconImage(png: png, site: site), best.side)
    }

    /// The picture the person picked at `url`. The size is looked at before the file is read.
    static func make(fromFile url: URL) throws -> IconImage {
        let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values?.isRegularFile == true else { throw IconError.notAnImage }
        guard (values?.fileSize ?? 0) <= Limits.file.bytes else { throw IconError.tooLarge }
        guard let data = try? Data(contentsOf: url) else { throw IconError.notAnImage }
        return try make(from: data, limits: .file).icon
    }

    /// `image` fitted in the middle of a clear square, as a PNG; nil when nothing in it shows.
    private static func redrawn(_ image: CGImage) -> Data? {
        guard let context = canvas() else { return nil }
        let scale = CGFloat(side) / CGFloat(max(image.width, image.height))
        let size = CGSize(width: CGFloat(image.width) * scale, height: CGFloat(image.height) * scale)
        context.interpolationQuality = .high
        context.draw(image, in: CGRect(
            x: (CGFloat(side) - size.width) / 2, y: (CGFloat(side) - size.height) / 2, width: size.width, height: size.height
        ))
        guard let drawn = context.makeImage(), pixels(of: context).contains(where: { $0.alpha > 0.1 }) else { return nil }
        let output = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(output, UTType.png.identifier as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(destination, drawn, nil)
        guard CGImageDestinationFinalize(destination), output.length <= maximumStoredBytes else { return nil }
        return output as Data
    }

    /// A clear square of `side`, in the one pixel format everything here is drawn in.
    private static func canvas() -> CGContext? {
        CGContext(
            data: nil, width: side, height: side, bitsPerComponent: 8, bytesPerRow: side * 4,
            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )
    }

    /// Each pixel's opacity and its brightness times that opacity, from 0 to 1.
    private static func pixels(of context: CGContext) -> [(alpha: Double, light: Double)] {
        guard let bytes = context.data?.assumingMemoryBound(to: UInt8.self) else { return [] }
        return (0..<side * side).map { pixel in
            let p = bytes + pixel * 4
            let light = 0.2126 * Double(p[0]) + 0.7152 * Double(p[1]) + 0.0722 * Double(p[2])
            return (Double(p[3]) / 255, light / 255)
        }
    }

    // MARK: Showing

    /// What goes behind an icon so it shows on the dark look and on the light one.
    enum Backdrop: Equatable {
        /// It fills its square by itself.
        case none
        /// See-through, so on a tile that contrasts with it: a black mark would vanish on the
        /// dark look, and a white one on a white tile.
        case light, dark
    }

    struct Drawn {
        let image: CGImage
        let backdrop: Backdrop
    }

    /// The icon ready to show; nil for data that isn't an icon this app made.
    func drawn() -> Drawn? {
        guard png.count <= Self.maximumStoredBytes,
              let source = CGImageSourceCreateWithData(png as CFData, nil),
              CGImageSourceGetType(source) as String? == UTType.png.identifier,
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              properties[kCGImagePropertyPixelWidth] as? Int == Self.side,
              properties[kCGImagePropertyPixelHeight] as? Int == Self.side,
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil),
              let context = Self.canvas() else { return nil }
        context.draw(image, in: CGRect(x: 0, y: 0, width: Self.side, height: Self.side))
        let pixels = Self.pixels(of: context)
        let clear = pixels.filter { $0.alpha < 0.9 }.count
        // Rounded corners alone clear a few percent; the tile is rounded too.
        guard Double(clear) > Double(pixels.count) * 0.15 else { return Drawn(image: image, backdrop: .none) }
        let alpha = pixels.reduce(0) { $0 + $1.alpha }
        let light = alpha > 0 ? pixels.reduce(0) { $0 + $1.light } / alpha : 0
        return Drawn(image: image, backdrop: light > 0.8 ? .dark : .light)
    }
}

enum IconError: LocalizedError, Equatable {
    case notAnImage
    case tooLarge

    var errorDescription: String? {
        switch self {
        case .notAnImage:
            localized("O Keys não conseguiu abrir este arquivo como imagem. Use PNG, JPEG, HEIC, WebP, GIF, TIFF ou ICO.")
        case .tooLarge:
            localized("Esta imagem é grande demais. Use uma de até 40 MB e 50 megapixels.")
        }
    }
}

extension IconImage {
    private enum CodingKeys: String, CodingKey {
        case png, site
    }

    /// Refuses what this app wouldn't have kept, so whoever reads one can drop it (see Credential).
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        png = try container.decode(Data.self, forKey: .png)
        site = try container.decodeIfPresent(String.self, forKey: .site)
        guard !png.isEmpty, png.count <= Self.maximumStoredBytes else {
            throw DecodingError.dataCorruptedError(forKey: .png, in: container, debugDescription: "not an icon")
        }
    }
}

/// The icons on screen, decoded once while the vault is open. In memory only, and emptied when the
/// vault locks (see `Vault.close`).
@MainActor
enum IconCache {
    private static var drawn: [Data: IconImage.Drawn?] = [:]

    static func drawn(_ icon: IconImage) -> IconImage.Drawn? {
        if let known = drawn[icon.png] { return known }
        if drawn.count > 500 { drawn = [:] }
        let new = icon.drawn()
        drawn[icon.png] = .some(new)
        return new
    }

    static func empty() { drawn = [:] }
    static var isEmpty: Bool { drawn.isEmpty }
}

/// A picture as an icon's tile: edge to edge, or on a backdrop when it is see-through.
struct IconTile: View {
    let drawn: IconImage.Drawn
    let size: CGFloat

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
        Image(decorative: drawn.image, scale: 1)
            .resizable()
            .interpolation(.high)
            .padding(drawn.backdrop == .none ? 0 : size * 0.16)
            .frame(width: size, height: size)
            .background {
                switch drawn.backdrop {
                case .none: Color.clear
                case .light: Color.white
                case .dark: Color(white: 0.13)
                }
            }
            .clipShape(shape)
            // A white tile would have no edge on the light look, nor a black one on the dark.
            .overlay(shape.strokeBorder(Theme.hairline, lineWidth: 1))
    }
}
