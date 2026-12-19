# termux_su — root shell inside Termux

Minimal su-style client for the PuraRoot temporary root: connects to the
payload's abstract socket `\0u466` and relays stdio (interactive uid-0
shell).

Works because the target policy allows:
`allow untrusted_app unix_stream_socket untrusted_app { connectto, ... }`
— Termux and the root server share the `untrusted_app` domain.

## Use (during an active root window)

```sh
# host: push the client
adb push termux_su /sdcard/Download/

# termux:
cp /sdcard/Download/termux_su ~/bin/su && chmod +x ~/bin/su
su          # uid=0(root) ...
```

A "root window" is the temporary-root state produced by the exploit chain
(see the main README). Build from source:

```sh
aarch64-linux-gnu-gcc -static -Os -o termux_su termux_su.c
```
