# VHS demo recording script (~15 seconds)
# Usage:
#   1. Start testbed in background: node examples/testbed/server.mjs &
#   2. Build binary: go build -o telyourleaks .
#   3. Run: vhs demo.tape

Output demo.gif

Require echo
Set Shell "powershell"
Set FontSize 14
Set Width 1100
Set Height 720
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

Type ".\telyourleaks.exe scan http://localhost:3000"
Sleep 400ms
Enter

Sleep 10s
