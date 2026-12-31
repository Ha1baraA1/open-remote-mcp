package executor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"golang.org/x/image/draw"
	"golang.org/x/sync/semaphore"
)

func BenchmarkReadImageTIFFProbe(b *testing.B) {
	data := tiffProbeFixture(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := probeImage(b.Context(), bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}

// Run each algorithm and source size in a separate process when comparing
// peak RSS. The source pixels are prepared outside the measured allocation.
func BenchmarkReadImageScale(b *testing.B) {
	for _, dimension := range []int{2049, 6324} {
		b.Run(fmt.Sprint(dimension), func(b *testing.B) {
			for _, algorithm := range []string{"area", "bilinear", "approx"} {
				b.Run(algorithm, func(b *testing.B) {
					src := makeTestImage(dimension, dimension)
					dstBounds := image.Rect(0, 0, maxImageDimension, maxImageDimension)
					b.ReportAllocs()
					for b.Loop() {
						if algorithm == "area" {
							if _, err := scaleImage(b.Context(), src, maxImageDimension); err != nil {
								b.Fatal(err)
							}
							continue
						}
						dst := image.NewNRGBA(dstBounds)
						var scaler draw.Scaler = draw.BiLinear
						if algorithm == "approx" {
							scaler = draw.ApproxBiLinear
						}
						scaler.Scale(dst, dstBounds, src, src.Bounds(), draw.Over, nil)
					}
				})
			}
		})
	}
}

func writeBenchImage(b *testing.B, path string, dimension int) {
	b.Helper()
	// Reuse one row of pixels. The source PNG decodes to a full-size color
	// image but fixture generation does not add a separate full-size heap.
	pixels := make([]byte, 4*dimension)
	rng := rand.New(rand.NewPCG(779, 413))
	for i := 0; i < len(pixels); i += 4 {
		v := rng.Uint32()
		pixels[i], pixels[i+1], pixels[i+2], pixels[i+3] = uint8(v), uint8(v>>8), uint8(v>>16), 255
	}
	img := &image.NRGBA{Pix: pixels, Rect: image.Rect(0, 0, dimension, dimension)}
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	encoder := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := encoder.Encode(f, img); err != nil {
		_ = f.Close()
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
}

// BenchmarkReadImageMixed exercises four large requests and a burst of small
// passthroughs. Include serialization of actual device.Result values after
// execution has released its image slots.
func BenchmarkReadImageMixed(b *testing.B) {
	for _, profile := range []struct {
		name      string
		countOnly int
	}{
		{name: "decode-4", countOnly: 4},
		{name: "decode-2", countOnly: 2},
		{name: "weighted"},
	} {
		b.Run(profile.name, func(b *testing.B) {
			if profile.countOnly > 0 {
				prevSlots, prevMemory := imageDecodeSlots, imageDecodeMemory
				imageDecodeSlots = make(chan struct{}, profile.countOnly)
				imageDecodeMemory = semaphore.NewWeighted(int64(profile.countOnly) * imageDecodeBytes)
				b.Cleanup(func() { imageDecodeSlots, imageDecodeMemory = prevSlots, prevMemory })
			}

			workspace := b.TempDir()
			writeBenchImage(b, filepath.Join(workspace, "large.png"), 6324)
			writeBenchImage(b, filepath.Join(workspace, "small.png"), 64)
			e, err := New(Config{Workspace: workspace}, nil)
			if err != nil {
				b.Fatal(err)
			}
			defer e.Close()
			large := device.ExecRequest{Name: "read_image", Args: json.RawMessage(`{"path":"large.png"}`), Timeout: 2 * time.Minute}
			small := device.ExecRequest{Name: "read_image", Args: json.RawMessage(`{"path":"small.png"}`), Timeout: 2 * time.Minute}

			const smallCalls = 24
			var smallLatency, jsonLatency []time.Duration
			b.ReportAllocs()
			for b.Loop() {
				var group sync.WaitGroup
				var calls [4 + smallCalls]struct {
					err             error
					service, encode time.Duration
				}
				call := func(i int, req device.ExecRequest) {
					start := time.Now()
					res := e.Execute(b.Context(), req)
					calls[i].service = time.Since(start)
					if res.IsError || res.Image == nil {
						calls[i].err = fmt.Errorf("execute %s: %v", req.Args, res.Value)
						return
					}
					start = time.Now()
					_, calls[i].err = json.Marshal(res)
					calls[i].encode = time.Since(start)
				}
				for i := range 4 {
					group.Go(func() { call(i, large) })
				}
				// Observe the batch under load before submitting the small
				// requests. Any startup error is still checked after joining.
				deadline := time.Now().Add(2 * time.Second)
				for len(imageReadSlots) != 4 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				for i := range smallCalls {
					group.Go(func() { call(i+4, small) })
				}
				group.Wait()
				for i, call := range calls {
					if call.err != nil {
						b.Fatal(call.err)
					}
					if i >= 4 {
						smallLatency = append(smallLatency, call.service)
					}
					jsonLatency = append(jsonLatency, call.encode)
				}
			}
			slices.Sort(smallLatency)
			slices.Sort(jsonLatency)
			b.ReportMetric(float64(smallLatency[(len(smallLatency)*95+99)/100-1])/float64(time.Millisecond), "p95-small-ms")
			b.ReportMetric(float64(jsonLatency[(len(jsonLatency)*95+99)/100-1])/float64(time.Millisecond), "p95-json-ms")
		})
	}
}
