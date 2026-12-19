# Mahoraga-4B showcase — deterministic VHS render
# Usage: vhs assets/demo.tape   (requires Charmbracelet VHS + ffmpeg)
# Renders assets/mahoraga_live_demo.gif (1200x720) with zero jitter.
# Uses --mock so the tape is reproducible without a running Ollama model;
# drop --mock (and keep --pace normal) for a live-model capture instead.

Output assets/mahoraga_live_demo.gif

Set FontSize 16
Set Width 1200
Set Height 720
Set TypingSpeed 20ms

Type "python scripts/showcase_demo.py --mock --pace normal"
Enter
Sleep 18s
