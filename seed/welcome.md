# OS

A local-first POSIX operating system running in your browser on persistent `os-cowfs`, with optional Cloud Sign-In for `/mnt/cloud` and collaborative apps.

Fresh boots sign in locally as `user` (`uid 1000`, `wheel`) with zero network traffic:

```text
pwd                           # /home/user
cat /proc/cmdline             # live kernel cmdline from /boot
bootctl status                # active systemd-boot BLS entry
findmnt --fstab               # mounts configured in /etc/fstab
open demo.slides.md           # preview slides or Markdown
present demo.slides.md        # present live via Present app
```

Standard local account management (`su`, `sudo`, `useradd`, `passwd`, `groupadd`) operates on local `/etc/{passwd,group,shadow}` on your `os-cowfs` root volume. Passwords are entered in prompts and never saved to shell history.

To attach `/mnt/cloud`, remote devices, or multi-sysroot Cloud IAM, open **Settings → Accounts & Cloud** (or `/login.html`) and sign in explicitly.

Images, audio, video, Markdown, `*.slides.md`, and PDFs have dedicated previews. Every command supports `-h`; `man` opens the built-in manual.

MP4 / MOV / M4V / M4A uploads are checked for faststart. When needed, run:

```bash
ffmpeg -i input.mp4 -c copy -movflags +faststart output.mp4
```
