package tools

import (
	"bytes"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	qrcodegen "github.com/skip2/go-qrcode"
	_ "golang.org/x/image/bmp"
	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

// QREncode renders text as a PNG QR code.
func QREncode(text string, size int) ([]byte, error) {
	if size < 64 || size > 2048 {
		size = 512
	}
	for _, level := range []qrcodegen.RecoveryLevel{qrcodegen.Medium, qrcodegen.Low} {
		if b, err := qrcodegen.Encode(text, level, size); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("this config is too long for a QR code; share it as a link or file")
}

// QRDecode finds a QR code in an image.
func QRDecode(data []byte) (string, error) {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", errors.New("cannot read the image")
	}
	hints := map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_TRY_HARDER: true, gozxing.DecodeHintType_CHARACTER_SET: "UTF-8"}
	for _, scale := range []float64{1, 0.5, 2} {
		im := img
		if scale != 1 {
			b := img.Bounds()
			w, h := int(float64(b.Dx())*scale), int(float64(b.Dy())*scale)
			if w < 40 || h < 40 || w*h > 40_000_000 {
				continue
			}
			dst := image.NewRGBA(image.Rect(0, 0, w, h))
			xdraw.ApproxBiLinear.Scale(dst, dst.Bounds(), img, b, xdraw.Src, nil)
			im = dst
		}
		src := gozxing.NewLuminanceSourceFromImage(im)
		for _, bin := range []gozxing.Binarizer{gozxing.NewHybridBinarizer(src), gozxing.NewGlobalHistgramBinarizer(src)} {
			bm, err := gozxing.NewBinaryBitmap(bin)
			if err != nil {
				continue
			}
			if r, err := qrcode.NewQRCodeReader().Decode(bm, hints); err == nil {
				return r.GetText(), nil
			}
		}
	}
	return "", errors.New("no QR code found")
}
