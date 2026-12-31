package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/image/bmp"
	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/tiff"
)

func makeTestImage(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x % 256), G: uint8(y % 256), B: 180, A: 255})
		}
	}
	return img
}

func readImageCall(t *testing.T, e *Executor, ctx context.Context, args map[string]any) device.Result {
	t.Helper()
	return e.Execute(ctx, device.ExecRequest{Name: "read_image", Args: testArgs(t, args)})
}

func encodedTestImage(t testing.TB, format string, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	img := makeTestImage(w, h)
	var err error
	switch format {
	case "png":
		err = png.Encode(&buf, img)
	case "bmp":
		err = bmp.Encode(&buf, img)
	case "tiff":
		err = tiff.Encode(&buf, img, nil)
	default:
		t.Fatalf("unknown image format %q", format)
	}
	testutil.NoError(t, err)
	return buf.Bytes()
}

func TestReadImagePassthroughPNG(t *testing.T) {
	workspace := t.TempDir()
	buf := encodedTestImage(t, "png", 120, 80)
	testWrite(t, filepath.Join(workspace, "sample.png"), buf)
	e := testExecutor(t, Config{Workspace: workspace})
	res := readImageCall(t, e, t.Context(), map[string]any{"path": "sample.png"})
	testutil.Requiref(t, !res.IsError && res.Image != nil, "read_image PNG failed: %+v", res)
	if res.Image.MIMEType != "image/png" || !bytes.Equal(res.Image.Data, buf) {
		t.Fatalf("expected lossless passthrough, mime=%q len=%d want=%d", res.Image.MIMEType, len(res.Image.Data), len(buf))
	}
	meta := res.Value.(map[string]any)
	if meta["converted"] != false || meta["resized"] != false || meta["width"] != 120 || meta["height"] != 80 {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
}

func TestReadImageConvertsBMPAndResizes(t *testing.T) {
	workspace := t.TempDir()
	buf := encodedTestImage(t, "bmp", 600, 300)
	testWrite(t, filepath.Join(workspace, "raw.bmp"), buf)
	e := testExecutor(t, Config{Workspace: workspace})
	res := readImageCall(t, e, t.Context(), map[string]any{"path": "raw.bmp", "max_dimension": 200})
	testutil.Requiref(t, !res.IsError && res.Image != nil, "read_image BMP failed: %+v", res)
	if res.Image.MIMEType != "image/png" && res.Image.MIMEType != "image/jpeg" {
		t.Fatalf("unexpected converted MIME type %q", res.Image.MIMEType)
	}
	decoded, _, err := image.Decode(bytes.NewReader(res.Image.Data))
	testutil.Requiref(t, err == nil, "converted image cannot be decoded: %v", err)
	if decoded.Bounds().Dx() != 200 || decoded.Bounds().Dy() != 100 {
		t.Fatalf("unexpected resized dimensions: %v", decoded.Bounds())
	}
	meta := res.Value.(map[string]any)
	testutil.Requiref(t, meta["converted"] == true && meta["resized"] == true && meta["original_format"] == "bmp", "unexpected metadata: %+v", meta)
}

func TestReadImageConvertsTIFF(t *testing.T) {
	workspace := t.TempDir()
	buf := encodedTestImage(t, "tiff", 40, 30)
	testWrite(t, filepath.Join(workspace, "sample.tiff"), buf)
	e := testExecutor(t, Config{Workspace: workspace})
	res := readImageCall(t, e, t.Context(), map[string]any{"path": "sample.tiff"})
	testutil.Requiref(t, !res.IsError && res.Image != nil, "read_image TIFF failed: %+v", res)
	img, _, err := image.Decode(bytes.NewReader(res.Image.Data))
	testutil.Requiref(t, err == nil && img.Bounds().Dx() == 40 && img.Bounds().Dy() == 30, "invalid converted TIFF: image=%v, err=%v", img, err)
}

func TestReadImageRejectsDecompressionBombHeader(t *testing.T) {
	workspace := t.TempDir()
	// Craft a minimal valid PNG header claiming 20000x20000 pixels (400 MP > 40 MP limit).
	data := encodedTestImage(t, "png", 1, 1)
	// PNG IHDR width is at offset 16..20, height at 20..24.
	binary.BigEndian.PutUint32(data[16:20], 20000)
	binary.BigEndian.PutUint32(data[20:24], 20000)
	binary.BigEndian.PutUint32(data[29:33], crc32.ChecksumIEEE(data[12:29]))
	testWrite(t, filepath.Join(workspace, "bomb.png"), data)
	e := testExecutor(t, Config{Workspace: workspace})
	res := readImageCall(t, e, t.Context(), map[string]any{"path": "bomb.png"})
	failure, _ := res.Value.(map[string]string)
	if !res.IsError || res.Image != nil || failure["error"] != "image dimensions 20000x20000 exceed safe decode limit" {
		t.Fatalf("expected decompression bomb to be rejected, got %+v", res)
	}
}

type countingImageReader struct {
	reader io.Reader
	read   int
}

func (r *countingImageReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += n
	return n, err
}

type countingTIFFReader struct {
	*bytes.Reader
	sequential int
	random     int
}

func (r *countingTIFFReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.sequential += n
	return n, err
}

func (r *countingTIFFReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	r.random += n
	return n, err
}

func tiffProbeFixture(t testing.TB) []byte {
	t.Helper()
	return encodedTestImage(t, "tiff", 1280, 1280)
}

func TestProbeImageTIFFUsesRandomAccess(t *testing.T) {
	data := tiffProbeFixture(t)
	r := &countingTIFFReader{Reader: bytes.NewReader(data)}
	in, err := probeImage(t.Context(), r)
	testutil.Requiref(t, err == nil && in.format == "tiff" && in.config.Width == 1280 && in.config.Height == 1280, "probe = %+v, %v", in, err)
	if r.random == 0 || r.sequential+r.random >= 64<<10 {
		t.Fatalf("read %d sequential + %d random bytes to probe %d byte TIFF", r.sequential, r.random, len(data))
	}
}

func TestProbeImageTIFFAdmissionCancellation(t *testing.T) {
	data := tiffProbeFixture(t)
	for range cap(tiffProbeSlots) {
		tiffProbeSlots <- struct{}{}
	}
	held := cap(tiffProbeSlots)
	defer func() {
		for range held {
			<-tiffProbeSlots
		}
	}()
	r := &countingTIFFReader{Reader: bytes.NewReader(data)}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := probeImage(ctx, r); !errors.Is(err, context.DeadlineExceeded) || r.random != 0 {
		t.Fatalf("queued probe made %d random reads and returned %v", r.random, err)
	}

	<-tiffProbeSlots
	held--
	if _, err := probeImage(t.Context(), bytes.NewReader(data)); err != nil {
		t.Fatalf("probe after releasing a slot: %v", err)
	}
	if len(tiffProbeSlots) != held {
		t.Fatalf("probe left %d slots occupied, want %d", len(tiffProbeSlots), held)
	}
}

func TestTIFFDecodeRejectsChangedConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "image.tiff")
	writeImage := func(w, h int) int64 {
		t.Helper()
		data := encodedTestImage(t, "tiff", w, h)
		testWrite(t, path, data)
		return int64(len(data))
	}

	writeImage(40, 30)
	f, err := os.Open(path)
	testutil.NoError(t, err)
	defer f.Close()
	in, err := probeImage(t.Context(), f)
	testutil.NoError(t, err)

	size := writeImage(30, 40)
	if _, err := in.decode(size); err == nil || err.Error() != "TIFF configuration changed during read" {
		t.Fatalf("decode with changed dimensions: %v", err)
	}
}

func TestProbeImageRejectsHeaderBeforePayload(t *testing.T) {
	data := encodedTestImage(t, "png", 1, 1)
	binary.BigEndian.PutUint32(data[16:20], 20000)
	binary.BigEndian.PutUint32(data[29:33], crc32.ChecksumIEEE(data[12:29]))
	data = append(data, make([]byte, 1<<20)...)

	reader := &countingImageReader{reader: bytes.NewReader(data)}
	_, err := probeImage(t.Context(), reader)
	testutil.Requiref(t, err != nil && err.Error() == "image dimensions 20000x1 exceed safe decode limit", "expected image dimensions error, got %v", err)
	if reader.read >= len(data) {
		t.Fatalf("read all %d bytes before rejecting the header", reader.read)
	}
}

func TestProbeImageRejectsNonImageBeforePayload(t *testing.T) {
	data := append([]byte("not an image"), make([]byte, 1<<20)...)
	reader := &countingImageReader{reader: bytes.NewReader(data)}
	_, err := probeImage(t.Context(), reader)
	if err == nil || reader.read >= len(data) {
		t.Fatalf("invalid image: read=%d of %d bytes, err=%v", reader.read, len(data), err)
	}
}

func TestImagePassthroughKeepsBufferedPrefix(t *testing.T) {
	buf := encodedTestImage(t, "png", 50, 50)
	data := append(buf, make([]byte, 8192)...)
	reader := &countingImageReader{reader: bytes.NewReader(data)}
	in, err := probeImage(t.Context(), reader)
	testutil.NoError(t, err)
	raw, err := in.passthrough()
	testutil.NoError(t, err)
	if !bytes.Equal(raw, data) || reader.read != len(data) || in.format != "png" || in.config.Width != 50 || in.config.Height != 50 {
		t.Fatalf("input changed after header validation: read=%d, format=%s, dimensions=%dx%d", reader.read, in.format, in.config.Width, in.config.Height)
	}
}

type failingImageReader struct {
	data []byte
	err  error
}

func (r *failingImageReader) Read(p []byte) (int, error) {
	return copy(p, r.data), r.err
}

func TestProbeImagePropagatesHeaderReadError(t *testing.T) {
	buf := encodedTestImage(t, "png", 1, 1)
	want := errors.New("read failure")
	_, err := probeImage(t.Context(), &failingImageReader{data: buf, err: want})
	testutil.Requiref(t, errors.Is(err, want), "read error = %v, want %v", err, want)
}

type imageTailReader struct{}

func (imageTailReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestImageStreamingChecksRemainingInput(t *testing.T) {
	pngBytes := encodedTestImage(t, "png", 12, 10)
	readFailure := errors.New("image tail read failure")
	tests := []struct {
		name    string
		size    int64
		tailErr error
		wantErr error
	}{
		{name: "exact limit", size: maxImageReadBytes},
		{name: "oversized after a complete image", size: maxImageReadBytes + 1, wantErr: errImageInputLimit},
		{name: "read failure after a complete image", size: maxImageOutputBytes + 2, tailErr: readFailure, wantErr: readFailure},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parts := []io.Reader{
				bytes.NewReader(pngBytes),
				io.LimitReader(imageTailReader{}, tc.size-int64(len(pngBytes))),
			}
			if tc.tailErr != nil {
				parts = append(parts, &failingImageReader{err: tc.tailErr})
			}
			r := &countingImageReader{reader: io.MultiReader(parts...)}
			in, err := probeImage(t.Context(), r)
			testutil.NoError(t, err)
			raw, err := in.passthrough()
			if err != nil || raw != nil || r.read != maxImageOutputBytes+1 {
				t.Fatalf("large passthrough probe: read=%d accepted=%t error=%v", r.read, raw != nil, err)
			}
			decoded, err := in.decode(tc.size)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("streaming decode error=%v, want %v", err, tc.wantErr)
			}
			if err == nil && (r.read != int(tc.size) || decoded.Bounds().Size() != image.Pt(12, 10)) {
				t.Fatalf("decoded size=%v after reading %d bytes", decoded.Bounds().Size(), r.read)
			}
		})
	}
}

func TestImageStreamingCancelBeforeDrain(t *testing.T) {
	raw := encodedTestImage(t, "png", 12, 10)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := io.MultiReader(bytes.NewReader(raw), &cancelImageTail{cancel: cancel})
	in, err := probeImage(ctx, r)
	testutil.NoError(t, err)
	if _, err := in.decode(int64(len(raw))); !errors.Is(err, context.Canceled) {
		t.Fatalf("streaming decode error=%v, want cancellation", err)
	}
}

type cancelImageTail struct{ cancel context.CancelFunc }

func (r *cancelImageTail) Read(_ []byte) (int, error) {
	r.cancel()
	return 0, io.EOF
}

func makeNoiseImage(dimension int, alpha bool) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, dimension, dimension))
	rng := rand.New(rand.NewPCG(779, 413))
	for i := 0; i < len(img.Pix); i += 4 {
		v := rng.Uint32()
		a := uint8(255)
		if alpha {
			a = uint8(v >> 24)
		}
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = uint8(v), uint8(v>>8), uint8(v>>16), a
	}
	return img
}

func TestEncodeImagePNGOutputBudgets(t *testing.T) {
	tests := []struct {
		name  string
		size  int
		alpha bool
		mime  string
	}{
		{name: "opaque PNG under 2 MiB", size: 480, mime: "image/png"},
		{name: "opaque PNG over 2 MiB", size: 1000, mime: "image/jpeg"},
		{name: "alpha PNG between 2 and 4 MiB", size: 960, alpha: true, mime: "image/png"},
		{name: "alpha PNG over 4 MiB", size: 1100, alpha: true, mime: "image/jpeg"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, mime, size, err := encodeFriendlyImage(t.Context(), makeNoiseImage(tc.size, tc.alpha), "png")
			if err != nil || mime != tc.mime || len(raw) > maxImageOutputBytes || size != image.Pt(tc.size, tc.size) {
				t.Fatalf("encode bytes=%d MIME=%s size=%v error=%v, want %s", len(raw), mime, size, err, tc.mime)
			}
			if mime == "image/png" && (len(raw) > preferPNGMaxBytes) != tc.alpha {
				t.Fatalf("PNG bytes=%d do not exercise the intended threshold", len(raw))
			}
		})
	}
}

func TestEncodeImageJPEGQualityAndResizeFallback(t *testing.T) {
	img := makeNoiseImage(256, false)
	encode := func(quality int) []byte {
		var b bytes.Buffer
		testutil.NoError(t, jpeg.Encode(&b, img, &jpeg.Options{Quality: quality}))
		return b.Bytes()
	}
	q85, q70 := encode(85), encode(70)
	if len(q85) <= len(q70) {
		t.Fatal("fixture does not distinguish the JPEG quality levels")
	}
	tests := []struct {
		name  string
		limit int
		want  []byte
		size  int
	}{
		{name: "quality 85", limit: len(q85), want: q85, size: 256},
		{name: "quality 70", limit: len(q70), want: q70, size: 256},
		{name: "resize", limit: len(q70) - 1, size: 192},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf := imageBuffer{ctx: t.Context(), limit: tc.limit}
			got, size, err := encodeImageJPEG(&buf, img)
			if err != nil || size != image.Pt(tc.size, tc.size) || len(got) > tc.limit || cap(buf.data) > tc.limit {
				t.Fatalf("encode size=%v len=%d capacity=%d error=%v", size, len(got), cap(buf.data), err)
			}
			testutil.Require(t, tc.want == nil || bytes.Equal(got, tc.want), "JPEG output differs from the expected quality")
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := encodeFriendlyImage(ctx, img, "png"); !errors.Is(err, context.Canceled) {
		t.Fatalf("encode canceled image: %v", err)
	}
}

// detailImage generates a white screenshot with small text and thin strokes.
// The semi-transparent strip uses 16-bit premultiplied colors.
type detailImage struct {
	image.Rectangle
	labels *image.Gray
}

func (d detailImage) ColorModel() color.Model { return color.RGBA64Model }
func (d detailImage) At(x, y int) color.Color { return d.RGBA64At(x, y) }
func (d detailImage) RGBA64At(x, y int) color.RGBA64 {
	switch {
	case image.Pt(x, y).In(d.labels.Rect):
		v := uint16(d.labels.GrayAt(x, y).Y) * 257
		return color.RGBA64{R: v, G: v, B: v, A: 65535}
	case y >= 74 && y < 86 && x >= 191 && x <= 239 && (x-191)%4 == 0:
		return color.RGBA64{A: 65535}
	case y >= 107 && y < 122 && x < 501:
		return color.RGBA64{}
	case y >= 107 && y < 122:
		return color.RGBA64{R: 43690, G: 4096, B: 1207, A: 43690}
	default:
		return color.RGBA64{R: 65535, G: 65535, B: 65535, A: 65535}
	}
}

func TestScaleImagePreservesTextStrokesAnd16BitAlphaEdge(t *testing.T) {
	labelRect := image.Rect(23, 26, 143, 58)
	labels := image.NewGray(labelRect)
	draw.Draw(labels, labelRect, image.White, image.Point{}, draw.Src)
	label := font.Drawer{Dst: labels, Src: image.Black, Face: basicfont.Face7x13, Dot: fixed.P(24, 40)}
	label.DrawString("read_image 2.0")
	const size = 2048
	for _, source := range []int{2049, 6324} {
		t.Run(fmt.Sprintf("%d_to_%d", source, size), func(t *testing.T) {
			in := detailImage{Rectangle: image.Rect(0, 0, source, source), labels: labels}
			scaled, err := scaleImage(t.Context(), in, size)
			testutil.Requiref(t, err == nil && scaled.Bounds().Size() == image.Pt(size, size), "scale: %v", err)
			visibleInk := 0
			for y := labelRect.Min.Y * size / source; y <= labelRect.Max.Y*size/source; y++ {
				for x := labelRect.Min.X * size / source; x <= labelRect.Max.X*size/source; x++ {
					r, _, _, _ := scaled.At(x, y).RGBA()
					if r < 55000 {
						visibleInk++
					}
				}
			}
			if visibleInk < 20 {
				t.Fatalf("only %d text pixels retained useful contrast", visibleInk)
			}
			target := func(x int) int { return (2*x + 1) * size / (2 * source) }
			for x := 191; x <= 239; x += 4 {
				r, _, _, _ := scaled.At(target(x), target(79)).RGBA()
				if r >= 65535 {
					t.Fatalf("one-pixel stroke at source x=%d disappeared", x)
				}
			}
			// The output pixel straddling the edge must preserve the visible
			// color and average alpha by exact source coverage.
			x := 501 * size / source
			y := target(114)
			wantA := uint8(((x+1)*source - 501*size) * 170 / source)
			p := color.NRGBAModel.Convert(scaled.At(x, y)).(color.NRGBA)
			if p.R < 254 || p.G != 24 || p.B != 7 || p.A < wantA || p.A > wantA+1 {
				t.Fatalf("premultiplied 16-bit edge changed: got %v, expected RGB 255/24/7 and alpha %d±1", p, wantA)
			}
		})
	}
}

func TestReadImageRejectsNonImageAndSymlink(t *testing.T) {
	workspace := t.TempDir()
	textPath := filepath.Join(workspace, "notes.txt")
	testWrite(t, textPath, "not an image\n")
	testutil.NoError(t, os.Symlink(textPath, filepath.Join(workspace, "link.png")))
	e := testExecutor(t, Config{Workspace: workspace})
	if res := readImageCall(t, e, t.Context(), map[string]any{"path": "notes.txt"}); !res.IsError {
		t.Fatalf("expected text file to be rejected: %+v", res)
	}
	if res := readImageCall(t, e, t.Context(), map[string]any{"path": "link.png"}); !res.IsError {
		t.Fatalf("expected symlink to be rejected: %+v", res)
	}
}

func TestReadImageDecodeSemaphoreRespectsCancellation(t *testing.T) {
	workspace := t.TempDir()
	buf := encodedTestImage(t, "bmp", 100, 100)
	testWrite(t, filepath.Join(workspace, "raw.bmp"), buf)
	buf = encodedTestImage(t, "png", 100, 100)
	testWrite(t, filepath.Join(workspace, "sample.png"), buf)
	for range maxConcurrentDecode {
		imageDecodeSlots <- struct{}{}
	}
	defer func() {
		for range maxConcurrentDecode {
			<-imageDecodeSlots
		}
	}()
	e := testExecutor(t, Config{Workspace: workspace})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	res := readImageCall(t, e, ctx, map[string]any{"path": "raw.bmp"})
	assertFileContextFailure(t, res, "timeout", context.DeadlineExceeded)
	if res := readImageCall(t, e, t.Context(), map[string]any{"path": "sample.png"}); res.IsError || res.Image == nil {
		t.Fatalf("PNG passthrough waited for the decode slot: %+v", res)
	}
}

type imageReadWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *imageReadWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestReadImageChecksSizeAfterWaiting(t *testing.T) {
	workspace := t.TempDir()
	buf := encodedTestImage(t, "bmp", 100, 100)
	path := filepath.Join(workspace, "raw.bmp")
	testWrite(t, path, buf)
	for range maxConcurrentImages {
		imageReadSlots <- struct{}{}
	}
	held := maxConcurrentImages
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		for range held {
			<-imageReadSlots
		}
	}()

	e := testExecutor(t, Config{Workspace: workspace})
	s := e.acquire()
	defer e.release(s)
	args := testArgs(t, map[string]any{"path": "raw.bmp"})
	waitCtx := &imageReadWaitContext{Context: ctx, waiting: make(chan struct{})}
	result := make(chan device.Result, 1)
	wg.Go(func() { result <- s.readImage(waitCtx, args) })
	select {
	case <-waitCtx.waiting:
	case res := <-result:
		t.Fatalf("read_image returned before a slot became available: %+v", res)
	case <-time.After(5 * time.Second):
		t.Fatal("read_image did not reach the semaphore")
	}

	// Grow the already-open file after its initial stat but before its read.
	testutil.NoError(t, os.Truncate(path, maxImageReadBytes+1))
	<-imageReadSlots
	held--
	select {
	case res := <-result:
		failure, _ := res.Value.(map[string]string)
		if !res.IsError || failure["error"] != fmt.Sprintf("image file exceeds %d MiB limit", maxImageReadBytes>>20) {
			t.Fatalf("expected a grown input to exceed the read limit: %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read_image did not finish after a slot became available")
	}
}

func TestReadImageDecodeBudgetUsesPixelFormat(t *testing.T) {
	workspace := t.TempDir()
	const width = 1600
	const height = 1400
	images := map[string]image.Image{
		"8.png":  image.NewRGBA(image.Rect(0, 0, width, height)),
		"16.png": image.NewRGBA64(image.Rect(0, 0, width, height)),
	}
	for name, img := range images {
		var data bytes.Buffer
		testutil.NoError(t, png.Encode(&data, img))
		testutil.NoError(t, os.WriteFile(filepath.Join(workspace, name), data.Bytes(), 0600))
	}
	// Both calls can enter the count-based slots, but the remaining byte
	// budget fits the 8-bit conversion only.
	const available = 29 << 20
	held := imageDecodeBytes - available
	testutil.NoError(t, imageDecodeMemory.Acquire(t.Context(), held))
	defer func() { imageDecodeMemory.Release(held) }()

	e := testExecutor(t, Config{Workspace: workspace})
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	result := readImageCall(t, e, ctx, map[string]any{"path": "16.png", "max_dimension": 64})
	assertFileContextFailure(t, result, "timeout", context.DeadlineExceeded)
	if result := readImageCall(t, e, t.Context(), map[string]any{"path": "8.png", "max_dimension": 64}); result.IsError || result.Image == nil {
		t.Fatalf("8-bit conversion after cancelling the queued call: %+v", result)
	}
	imageDecodeMemory.Release(held)
	held = 0
	if result := readImageCall(t, e, t.Context(), map[string]any{"path": "16.png", "max_dimension": 64}); result.IsError || result.Image == nil {
		t.Fatalf("16-bit conversion after releasing byte budget: %+v", result)
	}
}
