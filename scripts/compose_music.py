"""Synthesize the demo video's background music: an original, soft piano-and-pad loop.

    python scripts/compose_music.py --seconds 165 --out /tmp/rackwarden-music.wav

Composed and rendered entirely by this script (numpy only, no samples), so there is nothing to license.
"""

import argparse
import wave

import numpy as np

SR = 44100
BPM = 72
BEAT = 60 / BPM
BAR = 4 * BEAT

# Cmaj7 - Am7 - Fmaj7 - G(add9), two bars each (MIDI note numbers).
CHORDS = [[48, 55, 59, 64], [45, 52, 55, 60], [41, 48, 52, 57], [43, 50, 55, 57]]
# Melody notes are drawn from the chord tones plus the C major pentatonic scale, an octave up.
PENTA = [72, 74, 76, 79, 81, 84]


def hz(n: int) -> float:
    return 440.0 * 2 ** ((n - 69) / 12)


def pad(n: int, dur: float) -> np.ndarray:
    t = np.arange(int(dur * SR)) / SR
    f = hz(n)
    x = sum(np.sin(2 * np.pi * f * d * t) for d in (0.997, 1.0, 1.003)) / 3
    x += 0.25 * np.sin(2 * np.pi * 2 * f * t)
    env = np.minimum(1, t / 1.2) * np.minimum(1, (dur - t) / 1.2).clip(0)
    lfo = 0.85 + 0.15 * np.sin(2 * np.pi * 0.2 * t)
    return x * env * lfo


def piano(n: int, dur: float) -> np.ndarray:
    t = np.arange(int(dur * SR)) / SR
    f = hz(n)
    x = np.sin(2 * np.pi * f * t) + 0.35 * np.sin(2 * np.pi * 2 * f * t) + 0.12 * np.sin(2 * np.pi * 3 * f * t)
    env = (1 - np.exp(-t / 0.008)) * np.exp(-t / 0.9)
    return x * env


def reverb(x: np.ndarray) -> np.ndarray:
    y = x.copy()
    for delay_s, gain in ((0.031, 0.5), (0.047, 0.42), (0.071, 0.36), (0.113, 0.3), (0.167, 0.24), (0.241, 0.18),
                          (0.353, 0.13), (0.479, 0.09)):
        d = int(delay_s * SR)
        y[d:] += gain * x[:-d]
    return y


def compose(seconds: float, seed: int = 7) -> np.ndarray:
    rng = np.random.default_rng(seed)
    n = int((seconds + 3) * SR)
    pads, mel, bass = np.zeros(n), np.zeros(n), np.zeros(n)
    t0, ci = 0.0, 0
    while t0 < seconds:
        chord = CHORDS[ci % len(CHORDS)]
        dur = 2 * BAR
        for note in chord:
            seg = pad(note, dur + 1.0)
            a = int(t0 * SR)
            pads[a:a + len(seg)] += seg[: n - a]
        seg = 0.6 * np.sin(2 * np.pi * hz(chord[0] - 12) * np.arange(int(dur * SR)) / SR) * np.exp(
            -np.arange(int(dur * SR)) / SR / 3)
        a = int(t0 * SR)
        bass[a:a + len(seg)] += seg[: n - a]
        # Sparse melody: a note on most beats, some held, phrase rests every other chord.
        pool = sorted(set(PENTA + [c + 24 for c in chord if c + 24 <= 86]))
        last = int(rng.choice(pool))
        beats = 8 if ci % 2 == 0 else 5
        for b in range(beats):
            if rng.random() < 0.25:
                continue
            idx = pool.index(min(pool, key=lambda p: abs(p - last)))
            idx = int(np.clip(idx + rng.choice([-2, -1, 0, 1, 1, 2]), 0, len(pool) - 1))
            last = pool[idx]
            when = t0 + b * BEAT + (BEAT / 2 if rng.random() < 0.2 else 0)
            seg = piano(last, 2.5) * (0.55 + 0.2 * rng.random())
            a = int(when * SR)
            if a < n:
                mel[a:a + len(seg)] += seg[: n - a]
        t0 += dur
        ci += 1
    mix = 0.22 * pads + 0.35 * mel + 0.25 * bass
    mix = reverb(mix)[: int(seconds * SR)]
    t = np.arange(len(mix)) / SR
    mix *= np.minimum(1, t / 3) * np.minimum(1, (seconds - t) / 4).clip(0)
    return mix / np.max(np.abs(mix)) * 0.5


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=165)
    ap.add_argument("--out", default="/tmp/rackwarden-music.wav")
    a = ap.parse_args()
    x = compose(a.seconds)
    stereo = np.stack([x, np.roll(x, int(0.012 * SR))], axis=1)
    with wave.open(a.out, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes((stereo * 32767).astype("<i2").tobytes())
    print(a.out)


if __name__ == "__main__":
    main()
