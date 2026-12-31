//go:build linux || windows || darwin

package executor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"os"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	_ "golang.org/x/image/bmp"
	"golang.org/x/image/tiff"
	_ "golang.org/x/image/webp"
)

const (
	maxImageReadBytes       = limits.ImageReadBytes
	maxImageOutputBytes     = limits.ImageOutputBytes
	maxImageDimension       = limits.ImageMaxDimension
	maxImagePixels          = limits.ImageMaxDecodePixels
	maxDecodeDimension      = 16384
	preferPNGMaxBytes       = 2 << 20
	maxConcurrentImages     = 4
	maxConcurrentDecode     = 2
	maxConcurrentTIFFProbes = 2
)

var (
	// Limit retained input prefixes separately from decoded pixels. Requests
	// that can pass through do not need a decode slot.
	imageReadSlots   = make(chan struct{}, maxConcurrentImages)
	imageDecodeSlots = make(chan struct{}, maxConcurrentDecode)
	tiffProbeSlots   = make(chan struct{}, maxConcurrentTIFFProbes)

	errEncodedImageLimit = errors.New("encoded image exceeds output limit")
	errImageInputLimit   = fmt.Errorf("image file exceeds %d MiB limit", maxImageReadBytes>>20)
)

func friendlyImageMIME(format string) (string, bool) {
	switch format {
	case "png":
		return "image/png", true
	case "jpeg":
		return "image/jpeg", true
	case "webp":
		return "image/webp", true
	default:
		return "", false
	}
}

func imageHasAlpha(img image.Image) bool {
	type opaquer interface {
		Opaque() bool
	}
	if o, ok := img.(opaquer); ok {
		return !o.Opaque()
	}
	// Unknown color models may carry alpha. Preserve it when possible.
	return true
}

// scaleImage averages each destination pixel's source area in premultiplied
// color space. A single horizontal row is reused across neighboring output
// rows, keeping scratch space proportional to the destination width.
func scaleImage(ctx context.Context, src image.Image, maxDim int) (image.Image, error) {
	bounds := src.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	newW, newH := scaledImageSize(w, h, maxDim)
	if newW == w && newH == h {
		return src, ctx.Err()
	}
	dst := image.NewNRGBA(image.Rect(0, 0, newW, newH))

	pixelAt := func(x, y int) color.RGBA64 {
		r, g, b, a := src.At(x, y).RGBA()
		return color.RGBA64{R: uint16(r), G: uint16(g), B: uint16(b), A: uint16(a)}
	}
	if direct, ok := src.(image.RGBA64Image); ok {
		pixelAt = direct.RGBA64At
	}
	row := make([]imageSample, newW)
	sums := make([]imageSample, newW)
	area := uint64(w) * uint64(h)
	sourceY := -1
	for y := range newH {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Each source row has height newH and each output row has height h
		// in this integer grid. The overlap gives the exact vertical weight.
		end := (y + 1) * h
		for start := y * h; start < end; {
			sy := start / newH
			next := min(end, (sy+1)*newH)
			if sy != sourceY {
				resampleImageRow(row, bounds.Min.X, bounds.Min.Y+sy, w, pixelAt)
				sourceY = sy
			}
			weight := uint64(next - start)
			for x, p := range row {
				sum := &sums[x]
				sum.r += weight * p.r
				sum.g += weight * p.g
				sum.b += weight * p.b
				sum.a += weight * p.a
			}
			start = next
		}
		for x, sum := range sums {
			dst.SetNRGBA(x, y, sum.nrgba(area))
		}
		clear(sums)
	}
	return dst, nil
}

func scaledImageSize(w, h, maxDim int) (int, int) {
	if w <= maxDim && h <= maxDim {
		return w, h
	}
	scale := float64(maxDim) / float64(max(w, h))
	return max(1, int(math.Round(float64(w)*scale))), max(1, int(math.Round(float64(h)*scale)))
}

type imageSample struct{ r, g, b, a uint64 }

func resampleImageRow(row []imageSample, left, y, width int, at func(int, int) color.RGBA64) {
	outWidth := len(row)
	sourceX := left
	pixelEnd := outWidth
	pixel := at(sourceX, y)
	for x, start := 0, 0; x < outWidth; x++ {
		end := (x + 1) * width
		var sum imageSample
		for start < end {
			next := min(end, pixelEnd)
			weight := uint64(next - start)
			sum.r += weight * uint64(pixel.R)
			sum.g += weight * uint64(pixel.G)
			sum.b += weight * uint64(pixel.B)
			sum.a += weight * uint64(pixel.A)
			start = next
			if next == pixelEnd && sourceX+1 < left+width {
				sourceX++
				pixelEnd += outWidth
				pixel = at(sourceX, y)
			}
		}
		row[x] = sum
	}
}

func (p imageSample) nrgba(area uint64) color.NRGBA {
	alphaUnit := 257 * area
	alpha := uint8((p.a + alphaUnit/2) / alphaUnit)
	if alpha == 0 {
		return color.NRGBA{}
	}
	if p.a == 255*alphaUnit {
		return color.NRGBA{
			R: uint8((p.r + alphaUnit/2) / alphaUnit),
			G: uint8((p.g + alphaUnit/2) / alphaUnit),
			B: uint8((p.b + alphaUnit/2) / alphaUnit),
			A: alpha,
		}
	}
	return color.NRGBA{
		R: uint8((p.r*255 + p.a/2) / p.a),
		G: uint8((p.g*255 + p.a/2) / p.a),
		B: uint8((p.b*255 + p.a/2) / p.a),
		A: alpha,
	}
}

// imageBuffer enforces the writer's byte limit before growing its storage.
// Resetting data between attempts lets PNG and JPEG reuse the same buffer.
type imageBuffer struct {
	ctx   context.Context
	data  []byte
	limit int
}

func (b *imageBuffer) Write(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > b.limit-len(b.data) {
		return 0, errEncodedImageLimit
	}
	b.reserve(len(b.data) + len(p))
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *imageBuffer) reserve(size int) {
	if size > cap(b.data) {
		next := make([]byte, len(b.data), min(b.limit, max(size, 2*cap(b.data))))
		copy(next, b.data)
		b.data = next
	}
}

func encodeFriendlyImage(ctx context.Context, img image.Image, origFormat string) ([]byte, string, image.Point, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", image.Point{}, err
	}
	hasAlpha := imageHasAlpha(img)
	preferLossless := hasAlpha || origFormat == "png" || origFormat == "bmp" || origFormat == "gif"
	buf := imageBuffer{ctx: ctx, limit: maxImageOutputBytes}

	// Try PNG first when transparency must be preserved or for crisp lossless
	// screenshots/diagrams that stay compact.
	if preferLossless {
		if !hasAlpha {
			buf.limit = preferPNGMaxBytes
		}
		enc := png.Encoder{CompressionLevel: png.BestSpeed}
		err := enc.Encode(&buf, img)
		if ctx.Err() != nil {
			return nil, "", image.Point{}, ctx.Err()
		}
		if err == nil {
			return buf.data, "image/png", img.Bounds().Size(), nil
		}
	}

	buf.limit = maxImageOutputBytes
	raw, size, err := encodeImageJPEG(&buf, img)
	if err != nil {
		return nil, "", image.Point{}, err
	}
	return raw, "image/jpeg", size, nil
}

func encodeImageJPEG(buf *imageBuffer, current image.Image) ([]byte, image.Point, error) {
	ctx := buf.ctx
	for attempt := 0; attempt < 5; attempt++ {
		for _, quality := range []int{85, 70} {
			if err := ctx.Err(); err != nil {
				return nil, image.Point{}, err
			}
			buf.data = buf.data[:0]
			err := jpeg.Encode(buf, current, &jpeg.Options{Quality: quality})
			if ctx.Err() != nil {
				return nil, image.Point{}, ctx.Err()
			}
			switch {
			case err == nil:
				return buf.data, current.Bounds().Size(), nil
			case !errors.Is(err, errEncodedImageLimit):
				return nil, image.Point{}, fmt.Errorf("encode jpeg: %w", err)
			}
		}
		size := current.Bounds().Size()
		nextDim := int(math.Round(float64(max(size.X, size.Y)) * 0.75))
		if nextDim < 64 || attempt == 4 {
			break
		}
		var err error
		current, err = scaleImage(ctx, current, nextDim)
		if err != nil {
			return nil, image.Point{}, err
		}
	}
	return nil, image.Point{}, fmt.Errorf("encoded image exceeds %d MiB output limit", maxImageOutputBytes>>20)
}

type imageSource struct {
	ctx context.Context
	io.Reader
	err error
}

func (r *imageSource) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.Reader.Read(p)
	r.recordError(err)
	return n, err
}

func (r *imageSource) recordError(err error) {
	if r.err == nil && err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
}

type imageReaderAt struct {
	reader io.ReaderAt
	source *imageSource
}

func (r imageReaderAt) ReadAt(p []byte, offset int64) (int, error) {
	if err := r.source.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.reader.ReadAt(p, offset)
	r.source.recordError(err)
	return n, err
}

type imageInput struct {
	source    imageSource
	remaining io.LimitedReader
	prefix    imageBuffer
	config    image.Config
	format    string
}

func probeImage(ctx context.Context, source io.Reader) (*imageInput, error) {
	in := &imageInput{
		source: imageSource{ctx: ctx, Reader: source},
		prefix: imageBuffer{ctx: ctx, limit: maxImageReadBytes + 1},
	}
	in.remaining = io.LimitedReader{R: &in.source, N: maxImageReadBytes + 1}
	// Preserve consumed bytes for streaming decode. TIFF may store its IFD
	// after the pixels, so probe through the same handle without reading them.
	stream := bufio.NewReaderSize(io.TeeReader(&in.remaining, &in.prefix), 16)
	magic, _ := stream.Peek(4)
	var cfg image.Config
	var format string
	var err error
	if reader, ok := source.(io.ReaderAt); ok && (string(magic) == "II*\x00" || string(magic) == "MM\x00*") {
		cfg, err = in.probeTIFF(reader)
		format = "tiff"
	} else {
		cfg, format, err = image.DecodeConfig(stream)
	}
	if readErr := in.readError(); readErr != nil {
		return nil, readErr
	}
	if err != nil {
		return nil, errors.New("unsupported or invalid image file; supported formats are PNG, JPEG, WebP, GIF, BMP, TIFF")
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxDecodeDimension || cfg.Height > maxDecodeDimension || int64(cfg.Width)*int64(cfg.Height) > maxImagePixels {
		return nil, fmt.Errorf("image dimensions %dx%d exceed safe decode limit", cfg.Width, cfg.Height)
	}
	in.config, in.format = cfg, format
	return in, nil
}

func (in *imageInput) probeTIFF(reader io.ReaderAt) (image.Config, error) {
	if err := takeImageSlot(in.source.ctx, tiffProbeSlots); err != nil {
		return image.Config{}, err
	}
	defer func() { <-tiffProbeSlots }()
	bounded := io.NewSectionReader(imageReaderAt{reader: reader, source: &in.source}, 0, maxImageReadBytes)
	return tiff.DecodeConfig(bounded)
}

func (in *imageInput) readError() error {
	if err := in.source.ctx.Err(); err != nil {
		return err
	}
	if in.source.err != nil {
		return in.source.err
	}
	if in.remaining.N == 0 {
		return errImageInputLimit
	}
	return nil
}

// passthrough reads at most one byte beyond the output budget. A larger input
// leaves its prefix available for streaming conversion.
func (in *imageInput) passthrough() ([]byte, error) {
	if budget := maxImageOutputBytes + 1 - len(in.prefix.data); budget > 0 {
		in.prefix.limit = maxImageOutputBytes + 1
		if _, err := io.Copy(&in.prefix, io.LimitReader(&in.remaining, int64(budget))); err != nil {
			return nil, err
		}
	}
	if err := in.readError(); err != nil {
		return nil, err
	}
	if len(in.prefix.data) > maxImageOutputBytes {
		return nil, nil
	}
	return in.prefix.data, nil
}

func (in *imageInput) decode(sizeHint int64) (image.Image, error) {
	defer func() { in.prefix.data = nil }()
	if in.format == "tiff" {
		return in.decodeTIFF(sizeHint)
	}
	reader := io.MultiReader(bytes.NewReader(in.prefix.data), &in.remaining)
	img, _, err := image.Decode(reader)
	if readErr := in.readError(); readErr != nil {
		return nil, readErr
	}
	if err != nil {
		return nil, errors.New("failed to decode image file")
	}
	// Some decoders finish before EOF. Account for the rest of the
	// same bounded stream, including errors after a valid image.
	if _, err := io.Copy(io.Discard, &in.remaining); err != nil {
		return nil, err
	}
	return img, in.readError()
}

func (in *imageInput) decodeTIFF(sizeHint int64) (image.Image, error) {
	if sizeHint > int64(len(in.prefix.data)) && sizeHint <= maxImageReadBytes {
		in.prefix.reserve(int(sizeHint))
	}
	if _, err := io.Copy(&in.prefix, &in.remaining); err != nil {
		return nil, err
	}
	if err := in.readError(); err != nil {
		return nil, err
	}

	// Validate the immutable copy before allocating pixels. The source file
	// can change between the random-access probe and the full read.
	data := bytes.NewReader(in.prefix.data)
	reader := io.NewSectionReader(imageReaderAt{reader: data, source: &in.source}, 0, data.Size())
	cfg, err := tiff.DecodeConfig(reader)
	if readErr := in.readError(); readErr != nil {
		return nil, readErr
	}
	if err != nil {
		return nil, errors.New("failed to decode image file")
	}
	if cfg.Width != in.config.Width || cfg.Height != in.config.Height || pixelBytes(cfg.ColorModel) != pixelBytes(in.config.ColorModel) {
		return nil, errors.New("TIFF configuration changed during read")
	}

	img, err := tiff.Decode(reader)
	if readErr := in.readError(); readErr != nil {
		return nil, readErr
	}
	if err != nil {
		return nil, errors.New("failed to decode image file")
	}
	return img, nil
}

func takeImageSlot(ctx context.Context, slots chan struct{}) error {
	select {
	case slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-slots
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func checkImageSize(size int64) error {
	switch {
	case size == 0:
		return errors.New("image file is empty")
	case size > maxImageReadBytes:
		return errImageInputLimit
	default:
		return nil
	}
}

func imageFileSize(f *os.File) (int64, error) {
	meta, err := hostfs.StatFile(f)
	if err != nil {
		return 0, err
	}
	return meta.Size, checkImageSize(meta.Size)
}

func (s *snapshot) readImage(ctx context.Context, rawArgs json.RawMessage) device.Result {
	var a struct {
		Path         string      `json:"path"`
		MaxDimension optionalInt `json:"max_dimension"`
	}
	if err := decode(rawArgs, &a); err != nil {
		return fileFailure(err)
	}
	maxDim := maxImageDimension
	if a.MaxDimension.present {
		if a.MaxDimension.value < 64 || a.MaxDimension.value > maxImageDimension {
			return device.Failure(fmt.Sprintf("max_dimension must be between 64 and %d", maxImageDimension))
		}
		maxDim = a.MaxDimension.value
	}
	if err := ctx.Err(); err != nil {
		return fileFailure(err)
	}
	p, f, info, err := s.openRead(a.Path, false)
	if err != nil {
		return fileFailure(err)
	}
	defer f.Close()
	if err := checkImageSize(info.Size); err != nil {
		return fileFailure(err)
	}
	if err := takeImageSlot(ctx, imageReadSlots); err != nil {
		return fileFailure(err)
	}
	defer func() { <-imageReadSlots }()
	// The file may grow while the caller waits for either slot.
	if _, err := imageFileSize(f); err != nil {
		return fileFailure(err)
	}
	in, err := probeImage(ctx, f)
	if err != nil {
		return fileFailure(err)
	}
	cfg, format := in.config, in.format
	if mimeType, friendly := friendlyImageMIME(format); friendly && cfg.Width <= maxDim && cfg.Height <= maxDim {
		raw, err := in.passthrough()
		if err != nil {
			return fileFailure(err)
		}
		if raw != nil {
			return imageResult(p.Display, mimeType, raw, image.Pt(cfg.Width, cfg.Height), format, cfg)
		}
	}
	if err := takeImageSlot(ctx, imageDecodeSlots); err != nil {
		return fileFailure(err)
	}
	defer func() { <-imageDecodeSlots }()
	cost := imageDecodeCost(format, cfg, maxDim)
	if err := imageDecodeMemory.Acquire(ctx, cost); err != nil {
		return fileFailure(err)
	}
	defer imageDecodeMemory.Release(cost)
	size, err := imageFileSize(f)
	if err != nil {
		return fileFailure(err)
	}
	img, err := in.decode(size)
	if err != nil {
		return fileFailure(err)
	}
	scaled, err := scaleImage(ctx, img, maxDim)
	if err != nil {
		return fileFailure(err)
	}
	outBytes, outMIME, outSize, err := encodeFriendlyImage(ctx, scaled, format)
	if err != nil {
		return fileFailure(err)
	}
	return imageResult(p.Display, outMIME, outBytes, outSize, format, cfg)
}

func imageResult(path, outMIME string, outBytes []byte, outSize image.Point, format string, cfg image.Config) device.Result {
	converted := outMIME != "image/"+format
	resized := outSize.X != cfg.Width || outSize.Y != cfg.Height
	return device.Result{
		Value: map[string]any{
			"path":            path,
			"mime_type":       outMIME,
			"width":           outSize.X,
			"height":          outSize.Y,
			"bytes":           len(outBytes),
			"original_format": format,
			"original_width":  cfg.Width,
			"original_height": cfg.Height,
			"converted":       converted,
			"resized":         resized,
		},
		Image: &device.Image{Data: outBytes, MIMEType: outMIME},
	}
}
