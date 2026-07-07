# Scop3 console — ambient video (DEDSEC 1-bit)

Drop your Seedance-generated clips here and the console picks them up automatically
(served locally at `/assets/video/…`, never fetched from the internet). If a file is
missing, the console just falls back to the plain ink/grid background — nothing breaks.

Expected files (all optional, all local):

| file                  | what it is                                   | used by                     |
|-----------------------|----------------------------------------------|-----------------------------|
| `console-amb.mp4`     | ambient background loop (H.264)              | full-console backdrop       |
| `console-amb.webm`    | same loop, VP9 (smaller, modern browsers)    | full-console backdrop       |
| `console-poster.png`  | first frame (shown before the video plays)   | poster / reduced-motion     |
| `console-scan.mp4`    | short "analyzing/scanning" loop (H.264)      | analysis/thinking state     |
| `console-scan.webm`   | same, VP9                                    | analysis/thinking state     |

## Brand (must match — DEDSEC 1-bit)
Only three colors: ink `#0A0A0B`, bone `#ECE7DB`, blood red `#B5202C`. No blue, no neon,
no green, no legible text. CRT/dither/scanline texture. Keep motion low (it sits behind UI).

## Compress before dropping (keep the tool light)
```bash
# MP4 (H.264), ~1080p, dark-friendly:
ffmpeg -i in.mp4 -vf "scale=-2:1080,fps=24" -c:v libx264 -crf 30 -preset slow -an -movflags +faststart console-amb.mp4
# WebM (VP9), smaller:
ffmpeg -i in.mp4 -vf "scale=-2:1080,fps=24" -c:v libvpx-vp9 -crf 34 -b:v 0 -an console-amb.webm
# Poster (first frame):
ffmpeg -i console-amb.mp4 -frames:v 1 console-poster.png
```

Tweak intensity live: the console CSS exposes `--amb-opacity` (default `0.22`).
