//go:build linux || windows || darwin

package executor

import (
	"image"
	"image/color"
	"runtime"

	"golang.org/x/sync/semaphore"
)

const (
	desktopImageDecodeBytes = 128 << 20
	androidImageDecodeBytes = 64 << 20
)

var imageDecodeBytes = platformImageDecodeBytes()
var imageDecodeMemory = semaphore.NewWeighted(imageDecodeBytes)

func platformImageDecodeBytes() int64 {
	if runtime.GOOS == "android" {
		return androidImageDecodeBytes
	}
	return desktopImageDecodeBytes
}

func pixelBytes(model color.Model) int64 {
	switch model {
	case color.GrayModel, color.AlphaModel:
		return 1
	case color.Gray16Model, color.Alpha16Model:
		return 2
	case color.RGBA64Model, color.NRGBA64Model:
		return 8
	}
	if _, ok := model.(color.Palette); ok {
		return 1
	}
	return 4
}

// imageDecodeCost estimates the live codec and output work. Input prefixes
// remain bounded separately by the read slots and per-file read limit.
func imageDecodeCost(format string, config image.Config, maxDim int) int64 {
	width, height := int64(config.Width), int64(config.Height)
	pixels := width * height
	decoded := pixels * pixelBytes(config.ColorModel)
	switch format {
	case "png":
		// An interlaced pass can be live alongside the full pixel plane.
		decoded += decoded / 2
	case "jpeg":
		// Account for progressive coefficients and up to four padded
		// component planes, plus a converted pixel plane.
		paddedWidth, paddedHeight := (width+31)&^31, (height+31)&^31
		decoded = 24 * paddedWidth * paddedHeight
	case "tiff":
		// Account for a decompressed strip and buffer growth. A strip
		// may span the image, with at most eight bytes per pixel.
		decoded += 16 * pixels
	case "webp":
		// Lossless transforms can keep two pixel planes live. Lossy
		// decoding can also hold copies of compressed partitions.
		decoded = 12*pixels + maxImageReadBytes
	case "gif":
		decoded = 2 * pixels
	}

	outWidth, outHeight := scaledImageSize(config.Width, config.Height, maxDim)
	// The JPEG size fallback can briefly keep two scaled planes live. Leave
	// room for encoder scratch and overlapping bounded output buffers.
	encoding := 8*int64(outWidth)*int64(outHeight) + 2*maxImageOutputBytes + (1 << 20)
	return min(imageDecodeBytes, decoded+encoding)
}
