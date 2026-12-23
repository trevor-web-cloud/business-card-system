# Segmentation model (route C fallback)

- File: `u2netp.onnx` (4,574,861 bytes)
- Model: U-2-Net portable (u2netp), salient-object segmentation, 320x320 input
- Upstream: https://github.com/xuebinqin/U-2-Net (Apache-2.0)
- Downloaded from: https://github.com/danielgatis/rembg/releases/download/v0.0.0/u2netp.onnx
- SHA-256: 309c8469258dda742793dce0ebea8e6dd393174f89934733ecc8b14c76f4ddd8
- Downloaded: 2026-12-19
- Runtime: onnxruntime 1.32.0 (CPUExecutionProvider) in the scanner venv
- Used only when edge + mask border detection both fail; see preprocess.py _detect_quad_seg.
