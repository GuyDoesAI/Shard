//
//  WineSandbox+Scripts.swift
//  Whisky
//
//  This file is part of Whisky.
//
//  Whisky is free software: you can redistribute it and/or modify it under the terms
//  of the GNU General Public License as published by the Free Software Foundation,
//  either version 3 of the License, or (at your option) any later version.
//
//  Whisky is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
//  without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
//  See the GNU General Public License for more details.
//
//  You should have received a copy of the GNU General Public License along with Whisky.
//  If not, see https://www.gnu.org/licenses/.
//

extension WineSandbox {
    /// The sandbox profile. Later rules override earlier ones.
    static let profile = #"""
    (version 1)
    (allow default)

    ; No handing work to processes outside the sandbox.
    (deny lsopen)
    (deny appleevent-send)
    (deny job-creation)

    ; Write only to the bottle, its scratch space and the GPU shader cache.
    (deny file-write*)
    (allow file-write*
        (subpath "/dev")
        (subpath (param "PREFIX"))
        (subpath (param "SERVER"))
        (subpath (param "W0"))
        (subpath (param "W1"))
        (subpath (string-append (param "METAL") "/com.apple.metal")))
    (allow file-write-create (literal (param "SERVERROOT")))

    ; The app trusts these, so a program in the bottle may not edit them.
    (deny file-write*
        (literal (string-append (param "PREFIX") "/Metadata.plist"))
        (subpath (string-append (param "PREFIX") "/Program Settings"))
        (literal (string-append (param "W1") "/Metadata.plist"))
        (subpath (string-append (param "W1") "/Program Settings")))

    ; No reading user files or other drives beyond what was granted.
    (deny file-read-data
        (subpath "/Users")
        (subpath "/Volumes")
        (subpath "/private/var/folders")
        (subpath "/private/tmp"))
    (allow file-read-data
        (literal "/Users")
        (literal "/Volumes")
        (subpath (string-append (param "METAL") "/com.apple.metal"))
        (subpath (param "PREFIX"))
        (subpath (param "SERVER"))
        (subpath (param "W0"))
        (subpath (param "W1"))
        (subpath (param "G0")) (subpath (param "G1")) (subpath (param "G2"))
        (subpath (param "G3")) (subpath (param "G4")) (subpath (param "G5"))
        (subpath (param "G6")) (subpath (param "G7")) (subpath (param "G8"))
        (subpath (param "G9")) (subpath (param "G10")) (subpath (param "G11")))

    ; Start only the runtime's own programs. The repack engine also needs Python.
    (if (string=? (param "EXEC") "0")
        (begin
            (deny process-exec*)
            (allow process-exec* (subpath (param "G0")))))

    (if (string=? (param "NET") "0")
        (begin
            (deny network*)
            (deny device-microphone)
            (deny device-camera)
            (deny mach-lookup
                (global-name "com.apple.pasteboard.1")
                (global-name "com.apple.SecurityServer")
                (global-name "com.apple.nsurlsessiond"))))

    ; Another bottle's wineserver may be less contained than this one.
    (deny network-outbound (remote unix-socket (subpath (param "SERVERROOT"))))
    (allow network-bind (local unix-socket (subpath (param "SERVER"))))
    (allow network-inbound (local unix-socket (subpath (param "SERVER"))))
    (allow network-outbound (remote unix-socket (subpath (param "SERVER"))))
    """#

    /// Installed as `wine`, `wine64`, `wineloader` and `wineserver`. Run by
    /// `dash`, which takes no functions or startup files from the environment.
    static let launcher = #"""
    #!/bin/dash
    # Runs the real Wine binary of the same name inside the Shard sandbox.
    ROOT=@ROOT@
    RUNTIME_BIN=@RUNTIME_BIN@
    LIBRARIES=@LIBRARIES@
    APP=@APP@
    NAME=${0##*/}
    REAL="$RUNTIME_BIN/$NAME"
    PROFILE="$ROOT/shard.sb"
    BOX=/usr/bin/sandbox-exec

    die() { echo "shard sandbox: $*" >&2; exit 126; }

    # Sandboxes do not nest. If one cannot be applied, continue only after
    # proving this process is already contained.
    if ! $BOX -p '(version 1)(allow default)' /usr/bin/true 2>/dev/null; then
        if (: > "$ROOT/.containment-probe") 2>/dev/null; then
            die "could not start the sandbox"
        fi
        exec "$REAL" "$@"
    fi

    PREFIX=${WINEPREFIX:-"$ROOT/default-prefix"}
    /bin/mkdir -p "$PREFIX" || die "cannot create $PREFIX"
    PREFIX=$(cd -P "$PREFIX" && /bin/pwd -P) || die "cannot open the bottle"
    export WINEPREFIX="$PREFIX"
    KEY=$(/sbin/md5 -q -s "$PREFIX")
    MODE=$(/bin/cat "$ROOT/modes/$KEY" 2>/dev/null)
    [ "$MODE" = off ] && exec "$REAL" "$@"
    NET=0
    [ "$MODE" = network ] && NET=1

    SERVERROOT=/private/tmp/.wine-$(/usr/bin/id -u)
    SERVER="$SERVERROOT/server-$(printf '%x-%x' $(/usr/bin/stat -f '%d %i' "$PREFIX"))"
    /bin/mkdir -p -m 700 "$SERVERROOT" "$SERVER" || die "cannot create the server folder"
    export TMPDIR="$SERVER"
    METAL=$(/usr/bin/getconf DARWIN_USER_CACHE_DIR)
    METAL=$(cd -P "$METAL" && /bin/pwd -P) || METAL=/nonexistent

    # Programs the app was asked to open may sit outside the bottle. Remember
    # their folders, because the wineserver opens files for every program in
    # the bottle and keeps the grants it started with.
    GRANTS="$ROOT/grants/$KEY"
    CHANGED=0
    if [ "$NAME" != wineserver ]; then
        for ARG in "$@"; do
            case "$ARG" in /*) ;; *) continue ;; esac
            [ -f "$ARG" ] || continue
            DIR=$(cd -P "${ARG%/*}/" && /bin/pwd -P) || continue
            ITEM="$DIR"
            # Shortcuts inside a bottle are not trustworthy, so keys, app data
            # and other hidden or Library folders are never granted.
            case "$DIR/${ARG##*/}" in */.*|/Users/*/Library/*) continue ;; esac
            # System folders are readable already. Never open up a whole home,
            # drive or catch-all folder for one file in it.
            case "$DIR" in
                /System/*|/Library/*|/usr/*|/bin|/sbin) continue ;;
                /|/Users|/Users/*/Downloads|/Users/*/Desktop|/Users/*/Documents|/Volumes|/private/tmp)
                    ITEM="$DIR/${ARG##*/}" ;;
                /Users/*/*|/Volumes/*/*) ;;
                /Users/*|/Volumes/*) ITEM="$DIR/${ARG##*/}" ;;
            esac
            case "$ITEM/" in "$PREFIX"/*|"$LIBRARIES"/*|"$APP"/*) continue ;; esac
            /usr/bin/grep -qxF -- "$ITEM" "$GRANTS" 2>/dev/null && continue
            printf '%s\n' "$ITEM" >> "$GRANTS"
            CHANGED=1
        done
    fi

    # The app starts Wine from the launcher's folder, which the sandbox cannot
    # list. Start it from the runtime's own folder, as before.
    if [ "$(/bin/pwd -P)" = "$ROOT/launch/bin" ]; then
        cd "$RUNTIME_BIN" || die "cannot open the runtime"
    fi

    set -- "$REAL" "$@"
    INDEX=2
    if [ -f "$GRANTS" ]; then
        # Newest first; the profile has room for ten.
        LIST=$(/usr/bin/tail -n 10 "$GRANTS")
        OLDIFS=$IFS
        IFS='
    '
        set -f
        for ITEM in $LIST; do
            set -- -D "G$INDEX=$ITEM" "$@"
            INDEX=$((INDEX + 1))
        done
        set +f
        IFS=$OLDIFS
    fi
    while [ "$INDEX" -lt 12 ]; do
        set -- -D "G$INDEX=/nonexistent" "$@"
        INDEX=$((INDEX + 1))
    done
    set -- -f "$PROFILE" -D "NET=$NET" -D EXEC=0 -D "PREFIX=$PREFIX" -D "SERVER=$SERVER" \
        -D "SERVERROOT=$SERVERROOT" -D "METAL=$METAL" -D W0=/nonexistent -D W1=/nonexistent \
        -D "G0=$LIBRARIES" -D "G1=$APP" "$@"

    # A running wineserver cannot gain access, so restart it for a new grant.
    if [ "$CHANGED" = 1 ]; then
        "$RUNTIME_BIN/wineserver" -k -w >/dev/null 2>&1
    fi
    exec $BOX "$@"
    """#
}
