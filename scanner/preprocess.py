#!/usr/bin/env python3
"""Card photo preprocessing for the business-card scanner.

Steps (all optional, never break the scan):
  1. EXIF orientation fix (phone photos are often rotated by tag).
  2. Border detection -> perspective warp (auto-crop + deskew/
     straighten in one step). Route A: Canny edges (CLAHE-boosted, threshold
     ladder, morphological closing). Route B (fallback, white card on a
     light desk where the border is too weak for Canny): HSV bright /
     low-saturation mask + convex hull. Route C (last resort, only when
     A and B both fail): u2netp salient-object segmentation via
     onnxruntime (models/u2netp.onnx, Apache-2.0); mask -> largest
     contour -> convex hull, and pixels outside the warped mask are
     composited onto a pure-white canvas. The found quad is padded 2%
     outward so edge text is not clipped by the crop. Each route's warp
     must pass a plausibility gate (text-like edge density, contrast,
     bright low-saturation share, each compared with the original):
     a quad that cropped background instead of the card (observed
     2026-12-13: wood desk, no card at all) is rejected and the next
     route is tried, else the original image is used.
  3. Shadow removal + white-background normalization (warped cards
     only, both guarded): illumination-field division flattens a phone
     shadow band while preserving hue; a bright near-neutral background
     is then gained toward white (capped), cream/coloured/dark designs
     are left alone.
  4. Recognition enhancement: light CLAHE contrast (L channel, keeps
     colour) + upscale when the card is small. No denoise (smears strokes).
  5. Sharpening: light unsharp mask to compensate for soft focus.
  6. Quality gates (CardKeep distillation): sharpness (variance of
     Laplacian, long edge 1000 px), exposure by luminance percentiles
     (99th/1st), glare share of blown-out pixels in large areas. Flags
     only, never blocks the scan.
  7. QR codes (CardKeep distillation): a QR on the card is decoded and
     classified (vCard / MECARD contact, link, other); link warnings for
     shorteners, punycode, non-https, bare IP, userinfo.
  8. Optional auto-rotation (rotate_cw, judged by the vision model:
     0/90/180/270 degrees clockwise for upright text) applied before
     the final encode, so stored/emailed photos are upright. No
     geometry-based landscape forcing: genuine vertical cards must
     stay vertical, so orientation comes from the model alone.
Dual-path modes (2026-12-19): mode="recognition" feeds the vision
model (shadow removal + mild whitening capped at 1.15 gain, no upscale
beyond the native warp size); mode="archive" is the stored/emailed
photo (full whitening capped at 1.30, upscale-if-small as before).
If OpenCV is unavailable or no card border is found, the original
image is returned unchanged and info["detected"] is False.
"""
import io
import os
import re
import threading
import time

try:
    import cv2
    import numpy as np
except Exception:
    cv2 = None
    np = None


def _order_points(pts):
    pts = pts.reshape(4, 2).astype("float32")
    ordered = np.zeros((4, 2), dtype="float32")
    s = pts.sum(axis=1)
    ordered[0] = pts[np.argmin(s)]  # top-left
    ordered[2] = pts[np.argmax(s)]  # bottom-right
    d = np.diff(pts, axis=1).ravel()
    ordered[1] = pts[np.argmin(d)]  # top-right
    ordered[3] = pts[np.argmax(d)]  # bottom-left
    return ordered


def _try_approx(cnt, img_area, max_frac=0.90):
    """Try to turn a contour into a valid card quad. Multi-epsilon ladder;
    the quad must be 4 convex points with a plausible card area and aspect
    (long/short side 1.15-2.5; a real card is ~1.6 plus perspective)."""
    area = cv2.contourArea(cnt)
    if area < 0.15 * img_area or area > 0.95 * img_area:
        return None
    peri = cv2.arcLength(cnt, True)
    for eps in (0.01, 0.02, 0.03, 0.05):
        approx = cv2.approxPolyDP(cnt, eps * peri, True)
        if len(approx) != 4 or not cv2.isContourConvex(approx):
            continue
        q = _order_points(approx)
        w = max(np.linalg.norm(q[1] - q[0]), np.linalg.norm(q[2] - q[3]))
        h = max(np.linalg.norm(q[3] - q[0]), np.linalg.norm(q[2] - q[1]))
        if w < 200 or h < 100:
            continue
        r = max(w, h) / max(1.0, min(w, h))
        if not (1.15 <= r <= 2.5):
            continue
        # A quad covering most of the frame is not a crop (holder
        # texture / frame border merged into the contour, 2026-12-19:
        # geometric quads at 0.85-0.97 of frame on a black holder,
        # while the real card band was 0.32-0.45); accepting it
        # pre-empts the seg route that finds the real card. Geometric
        # routes cap at 0.80, seg at 0.90 (a genuine card filling
        # 0.80-0.90 still gets found by seg; beyond that the fallback
        # original is effectively the same picture).
        if cv2.contourArea(q.astype(np.float32)) > max_frac * img_area:
            continue
        return q
    return None


def _detect_quad_edge(img):
    """Route A: Canny edges. CLAHE first so a weak border on a light desk
    still produces edges; a threshold ladder + closing bridges gaps."""
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    g = clahe.apply(gray)
    g = cv2.GaussianBlur(g, (5, 5), 0)
    img_area = img.shape[0] * img.shape[1]
    for (lo, hi) in [(50, 150), (30, 90), (20, 60)]:
        edges = cv2.Canny(g, lo, hi)
        edges = cv2.morphologyEx(edges, cv2.MORPH_CLOSE, np.ones((5, 5), np.uint8))
        contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        for cnt in sorted(contours, key=cv2.contourArea, reverse=True)[:5]:
            q = _try_approx(cnt, img_area, max_frac=0.80)
            if q is not None:
                return q, "edge"
    return None, None


def _fill_holes(mask):
    """Fill enclosed holes (e.g. text) inside a mask region: flood-fill the
    background connected to the image corner, invert, OR with the mask."""
    # Pad with a 1px background ring before flooding: when the card
    # touches both side edges it splits the background into top/bottom
    # components, and flooding from corner (0,0) alone left the far
    # component unfilled, so it was misread as a hole and the mask
    # exploded to ~the full frame (2026-12-19, white card spanning the
    # frame width on a black holder). The ring connects every border
    # background component, so only truly enclosed holes get filled.
    padded = cv2.copyMakeBorder(mask, 1, 1, 1, 1, cv2.BORDER_CONSTANT,
                                value=0)
    ff = padded.copy()
    fmask = np.zeros((ff.shape[0] + 2, ff.shape[1] + 2), np.uint8)
    cv2.floodFill(ff, fmask, (0, 0), 255)
    holes = cv2.bitwise_not(ff)[1:-1, 1:-1]
    return cv2.bitwise_or(mask, holes)


def _detect_quad_mask(img):
    """Route B (fallback): a white card on a light desk. The card is bright
    and low-saturation, the desk darker / more saturated, so an HSV mask
    separates them even when the border has no usable Canny edge.
    Saturation ladder 25 -> 40: under warm light plus a phone shadow a
    white card's saturation exceeds 25 and the mask shrinks below the
    area floor (measured 2026-12-19, card on brown fabric: S<=25 gave
    13.4% of frame, S<=40 gave a valid 35.4% quad; S<=60 merged fabric
    highlights at 73%, so the ladder stops at 40). Every candidate must
    still pass _try_approx and the caller's warp-plausibility gate."""
    hsv = cv2.cvtColor(img, cv2.COLOR_BGR2HSV)
    img_area = img.shape[0] * img.shape[1]
    for smax in (25, 40):
        mask = cv2.inRange(hsv, np.array([0, 0, 120]), np.array([180, smax, 255]))
        mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, np.ones((15, 15), np.uint8))
        mask = _fill_holes(mask)
        contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        for cnt in sorted(contours, key=cv2.contourArea, reverse=True)[:3]:
            q = _try_approx(cv2.convexHull(cnt), img_area, max_frac=0.80)
            if q is not None:
                return q, "mask"
    return None, None


def _detect_quad(img):
    """Border detection, two routes. Returns (quad, route) with route
    'edge' / 'mask', or (None, None) when no card border is found."""
    q, route = _detect_quad_edge(img)
    if q is not None:
        return q, route
    return _detect_quad_mask(img)


def _detect_quads(img):
    """Candidate quads from both geometric routes, edge first. The caller
    warps and plausibility-checks each in turn, so a false quad from one
    route does not block the other route's real card. The segmentation
    route is separate (_detect_quad_seg) and runs only when both of
    these fail, because it costs ~seconds of CPU inference."""
    out = []
    for fn in (_detect_quad_edge, _detect_quad_mask):
        q, route = fn(img)
        if q is not None:
            out.append((q, route))
    return out


# --- Route C: u2netp segmentation fallback (2026-12-19) ---
# Model: u2netp (U-2-Net portable, Apache-2.0), 4.7 MB ONNX from the
# rembg release mirror; see models/README.md for source URL + SHA-256.
# Runs ONLY when edge + mask routes both fail. Any failure (missing
# onnxruntime, missing model, inference error/timeout) returns None
# and the caller falls through to the fallback-original behavior.
_SEG_MODEL_PATH = os.environ.get(
    "CARD_SEG_MODEL",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "models", "u2netp.onnx"))
_SEG_TIMEOUT_S = 10.0
_seg_session = None
_seg_lock = threading.Lock()
_seg_failed = False


def _seg_get_session():
    global _seg_session, _seg_failed
    if _seg_session is not None:
        return _seg_session
    if _seg_failed:
        return None
    with _seg_lock:
        if _seg_session is not None:
            return _seg_session
        if _seg_failed:
            return None
        try:
            import onnxruntime as ort
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 2
            _seg_session = ort.InferenceSession(
                _SEG_MODEL_PATH, sess_options=opts,
                providers=["CPUExecutionProvider"])
        except Exception:
            _seg_failed = True
            return None
    return _seg_session


def _seg_mask(img):
    """Salient-object mask (uint8 0/255, same size as img) + inference
    ms, or (None, None). Standard u2net preprocessing: 320x320,
    ImageNet mean/std after max-normalization."""
    sess = _seg_get_session()
    if sess is None:
        return None, None
    h, w = img.shape[:2]
    rgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB).astype(np.float32)
    rgb = rgb / max(float(rgb.max()), 1.0)
    small = cv2.resize(rgb, (320, 320))
    mean = np.array([0.485, 0.456, 0.406], np.float32)
    std = np.array([0.229, 0.224, 0.225], np.float32)
    x = ((small - mean) / std).transpose(2, 0, 1)[None].astype(np.float32)
    result = {}

    def _run():
        try:
            t0 = time.time()
            out = sess.run(None, {sess.get_inputs()[0].name: x})[0][0, 0]
            result["out"] = out
            result["ms"] = (time.time() - t0) * 1000.0
        except Exception:
            result["out"] = None

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    th.join(_SEG_TIMEOUT_S)
    out = result.get("out")
    if out is None:
        return None, None
    lo, hi = float(out.min()), float(out.max())
    prob = (out - lo) / max(hi - lo, 1e-6)
    prob = cv2.resize(prob, (w, h))
    return (prob > 0.5).astype(np.uint8) * 255, result.get("ms")


def _detect_quad_seg(img):
    """Route C: segmentation fallback. Returns (quad, mask, ms) or
    (None, None, ms). Mask -> largest contour -> convex hull ->
    _try_approx; the caller still applies the warp-plausibility gate."""
    mask, ms = _seg_mask(img)
    if mask is None:
        return None, None, ms
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL,
                                   cv2.CHAIN_APPROX_SIMPLE)
    if not contours:
        return None, None, ms
    cnt = max(contours, key=cv2.contourArea)
    quad = _try_approx(cv2.convexHull(cnt), img.shape[0] * img.shape[1])
    if quad is None:
        return None, None, ms
    return quad, mask, ms


def _pad_quad(quad, shape, frac=0.02):
    """Expand a quad slightly outward from its centroid so edge text is
    not clipped by the crop. Clamped to the image bounds."""
    c = quad.mean(axis=0)
    padded = c + (quad - c) * (1.0 + frac)
    padded[:, 0] = np.clip(padded[:, 0], 0, shape[1] - 1)
    padded[:, 1] = np.clip(padded[:, 1], 0, shape[0] - 1)
    return padded.astype("float32")


def _warp(img, quad, mask=None):
    """Perspective-warp img by quad. With mask given (seg route), also
    warp the mask with the same transform and return (warped, wmask);
    otherwise return warped only. None when the quad is too small."""
    (tl, tr, br, bl) = quad
    width = int(max(np.linalg.norm(tr - tl), np.linalg.norm(br - bl)))
    height = int(max(np.linalg.norm(bl - tl), np.linalg.norm(br - tr)))
    if width < 200 or height < 100:
        return None
    scale = min(1.0, 2000.0 / max(width, height))
    width, height = int(width * scale), int(height * scale)
    dst = np.array([[0, 0], [width - 1, 0], [width - 1, height - 1], [0, height - 1]], dtype="float32")
    matrix = cv2.getPerspectiveTransform(quad, dst)
    warped = cv2.warpPerspective(img, matrix, (width, height))
    if mask is None:
        return warped
    wmask = cv2.warpPerspective(mask, matrix, (width, height),
                                flags=cv2.INTER_NEAREST)
    return warped, wmask


def _white_canvas(warped, wmask):
    """Composite a seg-route warp onto pure white: pixels outside the
    card mask become 255. The mask is eroded slightly first so the
    background fringe along the card edge does not survive."""
    m = cv2.erode(wmask, np.ones((3, 3), np.uint8))
    out = warped.copy()
    out[m < 128] = 255
    return out


def _crop_metrics(img):
    """Signals that separate a card crop from a background crop:
    bright low-saturation share (white card body), text-like edge
    density, and grayscale contrast. Measured 2026-12-13: a wood-desk
    false crop scored bright 0.000 / edge 0.0000 / std 10.7, while
    real card crops scored bright >= 0.40 / edge >= 0.0108 / std >= 46."""
    hsv = cv2.cvtColor(img, cv2.COLOR_BGR2HSV)
    bright = float(np.mean((hsv[:, :, 2] >= 120) & (hsv[:, :, 1] <= 25)))
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    edges = cv2.Canny(cv2.GaussianBlur(gray, (5, 5), 0), 50, 150)
    return {"bright": round(bright, 3),
            "edge": round(float(np.mean(edges > 0)), 4),
            "std": round(float(gray.std()), 1)}


def _warp_plausible(warped, original):
    """Reject a warp that cropped background instead of the card.
    Conservative by design: a false reject only falls back to the
    original photo (still enhanced, still sent to the model), while
    a false accept sends the model a picture with no card at all.
    Each signal compares the crop against the original, so a dark
    or coloured card is not rejected for lacking a white body when
    the original lacks one too. Returns (ok, warped_metrics)."""
    wm = _crop_metrics(warped)
    om = _crop_metrics(original)
    bad = 0
    if wm["edge"] < 0.002 and om["edge"] >= 0.005:
        bad += 1  # crop has no text-like edges, original does
    if wm["std"] < 18.0 and om["std"] > 30.0:
        bad += 1  # crop is near-uniform, original is not
    if wm["bright"] < 0.05 and om["bright"] > 0.15:
        bad += 1  # crop lost the bright card body entirely
    if om["bright"] >= 0.30 and wm["bright"] <= 0.45 * om["bright"]:
        # Crop kept less than half the original's bright share: it
        # cropped the dark holder/background band, not the white card
        # (2026-12-19: bottom-half holder crop, bright 0.173 vs
        # original 0.513, passed the older rules on holder texture
        # edges). A real card crop's bright share rises, not collapses.
        bad += 2
    if wm["edge"] < 0.25 * om["edge"] and wm["std"] < 0.5 * om["std"]:
        bad += 1  # crop kept far less detail than the original
    return bad < 2, wm


def _enhance(img, upscale=True):
    """Light CLAHE contrast + upscale-if-small. Returns (img, flags).
    No denoise: fastNlMeans (h=8) smeared small CJK strokes and caused
    look-alike misreads (2026-12-13); detail preservation beats smoothness.
    upscale=False (recognition mode) keeps the native warp size: the
    model gains nothing from interpolated pixels, only token cost."""
    flags = {"denoised": False, "contrast": False, "upscaled": False}
    try:
        lab = cv2.cvtColor(img, cv2.COLOR_BGR2LAB)
        l, a, b = cv2.split(lab)
        clahe = cv2.createCLAHE(clipLimit=1.2, tileGridSize=(8, 8))
        l = clahe.apply(l)
        img = cv2.cvtColor(cv2.merge((l, a, b)), cv2.COLOR_LAB2BGR)
        flags["contrast"] = True
    except Exception:
        pass
    try:
        h, w = img.shape[:2]
        if upscale and max(h, w) < 1200:
            s = min(2.0, 2000.0 / max(h, w))
            img = cv2.resize(img, (int(w * s), int(h * s)), interpolation=cv2.INTER_CUBIC)
            flags["upscaled"] = True
    except Exception:
        pass
    return img, flags


def _remove_shadow(img):
    """Flatten uneven illumination (phone shadow band) on a warped card.

    Estimates the illumination field from the grayscale image by a large
    morphological closing (text/logo erased, shadow gradient kept) plus
    a wide Gaussian blur, then divides it out. The same factor is applied
    to all channels and normalized by the field's 90th percentile, so
    the shadow is lifted to the lit level while hue is preserved: a
    cream card stays cream, only the shadow gradient is removed.
    (Normalizing by the median instead pulled the lit area down when
    the shadow covered much of the card, leaving the background too
    dark for the capped whitening gain to reach white; per-channel
    division to 255 would also
    force the background white, which is _whiten_background's guarded
    job, not this step's.) Kernel scales with card width (61 px at
    ~1154 px wide in the 2026-12-19 prototype), clamped to [31, 101].

    Guard: only when the card is predominantly bright (median luminance
    >= 140). On a dark design the closing field tracks the artwork
    itself and division would wash it out, so dark cards pass through
    untouched. Returns (img, meta)."""
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    if float(np.median(gray)) < 140.0:
        return img, {"shadow_removed": False}
    w = img.shape[1]
    k = int(round(w / 19.0))
    k = max(31, min(101, k))
    if k % 2 == 0:
        k += 1
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k, k))
    bg = cv2.morphologyEx(gray, cv2.MORPH_CLOSE, kernel).astype(np.float32)
    bg = cv2.GaussianBlur(bg, (0, 0), sigmaX=k / 2)
    bg = np.maximum(bg, 1.0)
    factor = np.clip(float(np.percentile(bg, 90)) / bg, 0.5, 2.0)
    out = np.clip(img.astype(np.float32) * factor[:, :, None], 0, 255)
    lo, hi = np.percentile(bg, [5, 95])
    return out.astype(np.uint8), {
        "shadow_removed": True,
        "illumination": [round(float(lo), 1), round(float(hi), 1)],
    }


def _whiten_background(img, cap=1.30):
    """Normalize a white card's background to white (user request
    2026-12-19: cards are usually white-backed).

    Background colour is estimated as the per-channel median of the
    brightest decile of pixels. Guard: only whiten when that background
    is already bright (luminance >= 180) and near-neutral (channel
    spread <= 25), so cream / coloured / dark designs are never forced
    to white. Per-channel gain 255/bg is floored at 1.0 (brighten only,
    never darken) and capped at `cap` (archive 1.30, recognition 1.15),
    correcting lighting tint and exposure rather than redesigning the
    card. Returns (img, meta)."""
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    thr = np.percentile(gray, 90)
    px = img[gray >= thr]
    if len(px) == 0:
        return img, {"whitened": False}
    bg = np.median(px, axis=0).astype(np.float32)  # BGR
    meta = {"whitened": False, "bg_bgr": [round(float(c), 1) for c in bg]}
    bg_lum = float(0.114 * bg[0] + 0.587 * bg[1] + 0.299 * bg[2])
    if bg_lum < 180.0 or float(bg.max() - bg.min()) > 25.0:
        return img, meta
    gain = np.clip(255.0 / np.maximum(bg, 1.0), 1.0, cap)
    out = np.clip(img.astype(np.float32) * gain[None, None, :], 0, 255)
    meta["whitened"] = True
    meta["gain_bgr"] = [round(float(g), 3) for g in gain]
    return out.astype(np.uint8), meta


_QR_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "lnkd.in", "rb.gy",
    "qrco.de", "qr.codes", "s.id",
}


def _quality(gray):
    """CardKeep quality gates (quality.dart): sharpness, exposure by
    percentiles, glare share. Returns measurements + issue hints.
    Thresholds are CardKeep's starting values; they flag, never block."""
    h, w = gray.shape[:2]
    s = 1000.0 / max(h, w)
    small = cv2.resize(gray, (int(w * s), int(h * s)),
                       interpolation=cv2.INTER_AREA) if s < 1.0 else gray
    sharpness = float(cv2.Laplacian(small, cv2.CV_64F).var())
    lo, hi = np.percentile(gray, [1, 99])
    mask = (gray >= 253).astype(np.uint8)
    n, _labels, stats, _c = cv2.connectedComponentsWithStats(mask, connectivity=8)
    card_area = float(h * w)
    big = 0
    for i in range(1, n):
        area = stats[i, cv2.CC_STAT_AREA]
        if area >= 0.08 * card_area:
            big += area
    glare = big / card_area if card_area else 0.0
    issues = []
    if sharpness < 80.0:
        issues.append({"code": "blurry", "hint": "照片模糊，請拿穩重拍"})
    if glare >= 0.35:
        issues.append({"code": "glare", "hint": "反光，請稍微傾斜名片重拍"})
    if hi < 90.0:
        issues.append({"code": "dark", "hint": "光線太暗，請到明亮處重拍"})
    if lo > 225.0:
        issues.append({"code": "bright", "hint": "過曝，請避開強光重拍"})
    return {"sharpness": round(sharpness, 1), "highlight": round(float(hi), 1),
            "shadow": round(float(lo), 1), "glare": round(float(glare), 3),
            "issues": issues}


def _qr_link_warnings(url):
    """CardKeep LinkCheck (qr_content.dart), warnings in Chinese."""
    from urllib.parse import urlparse
    warnings = []
    try:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if u.scheme != "https":
            warnings.append("非 https 連結")
        if "xn--" in host:
            warnings.append("網址含特殊字元（punycode），可能為仿冒")
        if any(ord(c) > 127 for c in host):
            warnings.append("網址含非拉丁字元")
        if host in _QR_SHORTENERS:
            warnings.append("短網址，真實目標被隱藏")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            warnings.append("裸 IP 位址，非網站名稱")
        if u.username:
            warnings.append("網址含 @ 前文字，可能偽裝真實網站")
    except Exception:
        pass
    return warnings


def _detect_qr(img):
    """Decode a QR code on the card and classify it (CardKeep qr_content.dart).
    Returns {"kind": "none"|"contact"|"link"|"other", "raw": ..., "warnings": [...]}."""
    try:
        det = cv2.QRCodeDetector()
        text, _pts, _straight = det.detectAndDecode(img)
        if not text:
            try:
                ok, texts, _p, _s = det.detectAndDecodeMulti(img)
                if ok and texts:
                    text = next((t for t in texts if t), "")
            except Exception:
                pass
        if not text:
            return {"kind": "none"}
        t = text.strip()
        upper = t.upper()
        if upper.startswith("BEGIN:VCARD") or upper.startswith("MECARD:"):
            return {"kind": "contact", "raw": t[:2000]}
        from urllib.parse import urlparse
        u = urlparse(t)
        if u.scheme in ("http", "https") and u.hostname:
            return {"kind": "link", "raw": t[:500], "warnings": _qr_link_warnings(t)}
        return {"kind": "other", "raw": t[:500]}
    except Exception:
        return {"kind": "none"}


def _sharpen(img):
    # Light unsharp only; the old sigma=3 / 1.5x pass haloed small text.
    blurred = cv2.GaussianBlur(img, (0, 0), 2)
    return cv2.addWeighted(img, 1.25, blurred, -0.25, 0)


def _fix_exif(data):
    """Apply EXIF orientation tag using Pillow if available; else no-op."""
    try:
        from PIL import Image, ImageOps
        im = Image.open(io.BytesIO(data))
        im = ImageOps.exif_transpose(im)
        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=92)
        return buf.getvalue()
    except Exception:
        return data


def _norm_degrees(degrees_cw):
    """Normalize a clockwise rotation to one of 0/90/180/270."""
    try:
        d = int(round(float(degrees_cw)))
    except Exception:
        return 0
    return (int(round((((d % 360) + 360) % 360) / 90.0)) * 90) % 360


def _rotate_array(img, degrees_cw):
    """Rotate a cv2 image by 0/90/180/270 degrees clockwise."""
    if degrees_cw == 90:
        return cv2.rotate(img, cv2.ROTATE_90_CLOCKWISE)
    if degrees_cw == 180:
        return cv2.rotate(img, cv2.ROTATE_180)
    if degrees_cw == 270:
        return cv2.rotate(img, cv2.ROTATE_90_COUNTERCLOCKWISE)
    return img


def rotate_jpeg(data, degrees_cw, quality=92):
    """Rotate JPEG bytes by 0/90/180/270 degrees clockwise so the card
    text reads upright. Never raises; returns the original bytes when no
    rotation is needed or on any failure. Quality defaults high because
    the input is usually an already-encoded photo (avoid compounding
    JPEG artifacts on a pure rotation)."""
    d = _norm_degrees(degrees_cw)
    if not d or not data:
        return data
    try:
        if cv2 is not None:
            arr = np.frombuffer(data, dtype=np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            if img is not None:
                ok, buf = cv2.imencode(".jpg", _rotate_array(img, d),
                                       [cv2.IMWRITE_JPEG_QUALITY, quality])
                if ok:
                    return buf.tobytes()
        from PIL import Image
        im = Image.open(io.BytesIO(data))
        # Pillow transpose ROTATE_* is counter-clockwise; map CW degrees.
        t = getattr(Image, "Transpose", Image)
        method = {90: t.ROTATE_270, 180: t.ROTATE_180, 270: t.ROTATE_90}[d]
        buf = io.BytesIO()
        im.transpose(method).save(buf, format="JPEG", quality=quality)
        return buf.getvalue()
    except Exception:
        return data


def preprocess_image(data, rotate_cw=0, mode="archive"):
    """Return (jpeg_bytes, info). Never raises; falls back to original.
    rotate_cw (0/90/180/270, clockwise) turns the output upright before
    the final encode; the scan path passes 0 (orientation unknown until
    the model judges it), the save path passes the model's judgment.
    mode="recognition" (model input): mild whitening (gain cap 1.15),
    no upscale beyond native warp size. mode="archive" (stored/emailed
    photo): full whitening (cap 1.30) + upscale-if-small."""
    if mode not in ("recognition", "archive"):
        mode = "archive"
    info = {"detected": False, "angle_deg": None, "sharpened": False,
            "method": "original", "mode": mode}
    rotate_cw = _norm_degrees(rotate_cw)
    if rotate_cw:
        info["rotated_cw"] = rotate_cw
    if cv2 is None or not data:
        return rotate_jpeg(data, rotate_cw), info
    try:
        data = _fix_exif(data)
        arr = np.frombuffer(data, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            return rotate_jpeg(data, rotate_cw), info
        out = img

        def _try_candidate(quad, route, seg_mask=None):
            """Warp + plausibility-gate one candidate quad. On accept,
            record info and return the (possibly composited) warp."""
            quad = _pad_quad(quad, img.shape)
            if seg_mask is not None:
                res = _warp(img, quad, mask=seg_mask)
                if res is None:
                    return None
                warped, wmask = res
            else:
                warped = _warp(img, quad)
                wmask = None
                if warped is None:
                    return None
            ok, wm = _warp_plausible(warped, img)
            if not ok:
                # False quad (background crop): try the next route,
                # else fall through to the original image.
                info["crop_rejected"] = route
                info["crop_metrics"] = wm
                return None
            info["detected"] = True
            info["method"] = "warp"
            info["detect"] = route
            # angle of the card's top edge, degrees from horizontal
            dx, dy = quad[1] - quad[0]
            info["angle_deg"] = round(float(np.degrees(np.arctan2(dy, dx))), 1)
            try:
                frac = float(cv2.contourArea(
                    np.asarray(quad, dtype=np.float32))) / float(
                    img.shape[0] * img.shape[1])
                info["card_area_frac"] = round(frac, 3)
            except Exception:
                pass
            if wmask is not None:
                # Seg route: composite onto a pure-white canvas before
                # shadow removal / whitening.
                warped = _white_canvas(warped, wmask)
                info["white_canvas"] = True
            return warped

        for quad, route in _detect_quads(img):
            accepted = _try_candidate(quad, route)
            if accepted is not None:
                out = accepted
                break
        if not info["detected"]:
            # Route C: segmentation, only when both geometric routes
            # failed (no quad, or every warp rejected as implausible).
            try:
                quad, seg_mask, seg_ms = _detect_quad_seg(img)
                info["seg_model"] = "u2netp"
                if seg_ms is not None:
                    info["seg_ms"] = round(float(seg_ms), 1)
                if quad is not None:
                    accepted = _try_candidate(quad, "seg", seg_mask=seg_mask)
                    if accepted is not None:
                        out = accepted
            except Exception:
                pass
        try:
            info["quality"] = _quality(cv2.cvtColor(out, cv2.COLOR_BGR2GRAY))
        except Exception:
            pass
        if info.get("card_area_frac") is not None and info["card_area_frac"] < 0.35:
            q = info.setdefault("quality", {"issues": []})
            q.setdefault("issues", []).append(
                {"code": "small", "hint": "名片在畫面中太小，請靠近一點重拍"})
        # Shadow removal + white-background normalization, warped cards
        # only; the fallback-original path stays unchanged. Quality flags
        # above are measured before this so whitening cannot trip the
        # glare gate. Both steps are guarded and never raise out.
        if info["detected"]:
            try:
                out, sh = _remove_shadow(out)
                info.update(sh)
            except Exception:
                info["shadow_removed"] = False
            try:
                cap = 1.15 if mode == "recognition" else 1.30
                out, wh = _whiten_background(out, cap=cap)
                info.update(wh)
            except Exception:
                info["whitened"] = False
        qr = _detect_qr(out)
        out, enh = _enhance(out, upscale=(mode == "archive"))
        info.update(enh)
        info["enhanced"] = True
        if qr.get("kind") == "none":
            qr2 = _detect_qr(out)
            if qr2.get("kind") != "none":
                qr = qr2
        info["qr"] = qr
        out = _sharpen(out)
        info["sharpened"] = True
        if rotate_cw:
            out = _rotate_array(out, rotate_cw)
        ok, buf = cv2.imencode(".jpg", out, [cv2.IMWRITE_JPEG_QUALITY, 90])
        if not ok:
            return rotate_jpeg(data, rotate_cw), info
        return buf.tobytes(), info
    except Exception as e:
        info["error"] = str(e)[:200]
        return rotate_jpeg(data, rotate_cw), info


def preview_data_url(data, max_dim=640, quality=70):
    """Small JPEG data URL for showing the processed image in the browser.

    Kept small (well under ~25 KB) because large /scan responses are
    truncated in transit through Tailscale Funnel (observed cut at
    47,376 bytes on 2026-12-12); the full-resolution image is still
    the one sent to Inferway.
    """
    try:
        import base64
        if cv2 is not None:
            arr = np.frombuffer(data, dtype=np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            if img is not None:
                h, w = img.shape[:2]
                s = min(1.0, max_dim / max(h, w))
                if s < 1.0:
                    img = cv2.resize(img, (int(w * s), int(h * s)), interpolation=cv2.INTER_AREA)
                ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, quality])
                if ok:
                    return "data:image/jpeg;base64," + base64.b64encode(buf.tobytes()).decode()
        import base64 as _b64
        return "data:image/jpeg;base64," + _b64.b64encode(data).decode()
    except Exception:
        return None
