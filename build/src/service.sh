MODDIR="${0%/*}"

if [ -x "$MODDIR/cmd/treat-wheel" ]; then
  "$MODDIR/cmd/treat-wheel" >/dev/null 2>&1 &
fi
