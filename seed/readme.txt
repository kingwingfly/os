OS

Commands run on your local persistent os-cowfs root filesystem (and optionally /mnt/cloud after Cloud Sign-In), never on a remote host shell.

ls / cd / pwd / open / mkdir / rm / upload / mount / findmnt
bootctl / cryptsetup / service / present / iamctl / sysrootctl
su [-] [USER] / exit / sudo / passwd [--force]
chmod / chown / useradd / usermod / userdel / groupadd / groupmod / groupdel
whoami / id / groups / users / man / vim

Access follows owner/group/other rwx bits and POSIX ACLs.
Local root (uid 0) owns only this instance; wheel members can elevate local commands with sudo.
COMMAND -h / --help shows help. Ctrl+C interrupts the foreground process group.
