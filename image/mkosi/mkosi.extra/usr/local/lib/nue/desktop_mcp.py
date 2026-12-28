#!/usr/bin/python3
from __future__ import annotations

import base64
import json
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time

SHARED_DISPLAY = os.environ.get("NUE_DISPLAY", "")
SPACES_DIR = "/tmp/nue-spaces"
SOCKET_PATH = f"{SPACES_DIR}/ctl.sock"
CACHE_DIR = os.path.expanduser("~/.cache/nue/spaces")
WAIT_BUTTON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wait_button.py")
FIRST_DISPLAY = 100
BUTTONS = {"left": "1", "middle": "2", "right": "3"}
WHEEL = {"up": "4", "down": "5", "left": "6", "right": "7"}
KEYMAP_SETTLE = 0.2
MOTION_PAUSE = "0.02"
LONGEST_WAIT = 30.0
TOOL_ERRORS = (
    ArithmeticError,
    AttributeError,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    ValueError,
    subprocess.SubprocessError,
)
LAST_CONTROL = "\x9f"
ALT_KEYS = re.compile(r"\b(?:F(?:1[0-2]|[1-9])|KP_(?:Add|Divide|Multiply|Subtract))\b")
GEOMETRY = re.compile(
    r"^ +(Absolute upper-left X|Absolute upper-left Y|Width|Height): +(-?\d+)$",
    re.MULTILINE,
)
GEOMETRY_FIELDS = ("Absolute upper-left X", "Absolute upper-left Y", "Width", "Height")
CHROME = (
    "/usr/local/bin/google-chrome",
    "--ozone-platform=x11",
    "--password-store=basic",
    "--no-first-run",
    "--no-default-browser-check",
)

PRIVATE_INSTRUCTIONS = (
    "This session has its own private screen. The first desktop tool call creates it. Shells start "
    "headless, so call screen_info and wait for its reply before you start a GUI app from a shell. "
    "Use the launch tool, or `setsid -f`, for an app that must outlive its shell command. The "
    "screen closes 30 minutes after the session ends."
)
SHARED_INSTRUCTIONS = (
    f"The desktop tools use the shared screen DISPLAY={SHARED_DISPLAY}. Other sessions and people "
    "can use it at the same time."
)

space: dict = {}
space_lock = threading.Lock()
mouse_lock = threading.Lock()
keyboard_lock = threading.Lock()
output_lock = threading.Lock()
notices: list[str] = []
session = {"key": os.environ.get("CLAUDE_CODE_SESSION_ID", "")}


class Image:
    def __init__(self, data: bytes) -> None:
        self.data = data


def connect() -> socket.socket:
    try:
        owner = os.lstat(SPACES_DIR)
    except OSError:
        owner = None
    if owner and (not stat.S_ISDIR(owner.st_mode) or owner.st_uid != os.getuid()):
        raise RuntimeError(
            f"{SPACES_DIR} belongs to another user. Remove it with 'sudo rm -rf {SPACES_DIR}', then "
            "run 'systemctl --user restart nue-spaced'."
        )
    connection = socket.socket(socket.AF_UNIX)
    try:
        connection.connect(SOCKET_PATH)
    except OSError as error:
        connection.close()
        raise RuntimeError(
            f"The screen service does not answer ({error}). Check 'systemctl --user status "
            "nue-spaced'. It can need a few seconds after boot."
        ) from None
    return connection


def forget_space() -> None:
    if "stream" in space:
        space["stream"].close()
        space["connection"].close()
    space.clear()


def daemon(message: dict, retry: bool = True) -> dict:
    if "stream" not in space:
        space["connection"] = connect()
        space["stream"] = space["connection"].makefile("rw")
    try:
        space["stream"].write(json.dumps(message) + "\n")
        space["stream"].flush()
        line = space["stream"].readline()
        if not line:
            raise ConnectionError("the screen service closed the connection")
    except OSError:
        forget_space()
        if message["op"] == "create" and retry:
            return daemon(message, retry=False)
        raise RuntimeError(
            "The screen service restarted and closed this screen. Call screen_info for a new one."
        ) from None
    reply = json.loads(line)
    if "error" in reply:
        raise RuntimeError(reply["error"])
    return reply


def still_owned() -> bool:
    try:
        flags = socket.MSG_PEEK | socket.MSG_DONTWAIT
        return space["connection"].recv(1, flags) != b""
    except BlockingIOError:
        return True
    except OSError:
        return False


def x_server_answers(n: int) -> bool:
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(2)
        try:
            probe.connect(f"/tmp/.X11-unix/X{FIRST_DISPLAY + n}")
        except OSError:
            return False
    return True


def working_directory() -> str:
    try:
        return os.getcwd()
    except FileNotFoundError:
        path = os.readlink("/proc/self/cwd").removesuffix(" (deleted)")
        return path if os.path.isdir(path) else "/"


def agent_label() -> str:
    try:
        with open(f"/proc/{os.getppid()}/comm", errors="replace") as source:
            agent = source.read().strip()
    except OSError:
        agent = "agent"
    return f"{agent.capitalize()}: {os.path.basename(working_directory()) or '/'}"


def display() -> str:
    if SHARED_DISPLAY:
        return SHARED_DISPLAY
    with space_lock:
        previous = space.get("display")
        if previous and not (still_owned() and x_server_answers(space["n"])):
            forget_space()
        if "display" not in space:
            reply = daemon(
                {"op": "create", "key": session["key"], "label": agent_label()}
            )
            space.update(reply)
            if previous:
                notices.append(
                    f"The previous screen is gone. This session now has a new empty screen on "
                    f"DISPLAY={space['display']}. Start your apps there again."
                )
        return space["display"]


def current_space() -> dict:
    display()
    with space_lock:
        return dict(space)


def with_notices(text: str = "ok") -> str:
    with space_lock:
        pending = [text, *notices]
        notices.clear()
    return "\n".join(part for part in pending if part)


def screen_environment() -> dict[str, str]:
    return {**os.environ, "DISPLAY": display()}


def run(*command: str, timeout: float = 30) -> bytes:
    done = subprocess.run(
        command,
        env=screen_environment(),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    errors = done.stderr.decode(errors="replace").strip()
    if done.returncode != 0:
        raise RuntimeError(errors or f"{command[0]} failed with exit {done.returncode}")
    if command[:2] == ("xdotool", "key") and "No such key name" in errors:
        unique = "\n".join(dict.fromkeys(errors.splitlines()))
        raise RuntimeError(
            f"{unique}\nThe other keys in this call may have been pressed."
        )
    return done.stdout


def query(*command: str) -> str | None:
    done = subprocess.run(
        command, env=screen_environment(), capture_output=True, timeout=10, check=False
    )
    return done.stdout.decode(errors="replace") if done.returncode == 0 else None


def spawn(command: list[str]) -> str:
    if SHARED_DISPLAY:
        subprocess.Popen(
            command,
            env=screen_environment(),
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return ""
    display()
    with space_lock:
        unit = f"nue-space-{space['n']}-{os.urandom(4).hex()}.service"
        daemon({"op": "run", "argv": command, "cwd": working_directory(), "unit": unit})
    return unit


def client_windows() -> list[str] | None:
    listing = query("xprop", "-root", "_NET_CLIENT_LIST")
    if listing is None:
        raise RuntimeError(f"cannot read the windows on {display()}")
    if "window id" not in listing:
        return None
    windows = []
    for window in re.findall(r"0x[0-9a-f]+", listing.partition("#")[2]):
        kind = query("xprop", "-id", window, "_NET_WM_WINDOW_TYPE")
        if kind is not None and "_NET_WM_WINDOW_TYPE_DOCK" not in kind:
            windows.append(window)
    return windows


def parse_geometry(report: str) -> tuple[int, ...] | None:
    found = dict(GEOMETRY.findall(report))
    if not all(field in found for field in GEOMETRY_FIELDS):
        return None
    return tuple(int(found[field]) for field in GEOMETRY_FIELDS)


def app_windows() -> list[str] | None:
    windows = client_windows()
    if windows is None:
        return None
    rows = []
    for window in windows:
        title = query("xdotool", "getwindowname", window)
        geometry = parse_geometry(query("xwininfo", "-id", window) or "")
        if title is not None and geometry is not None:
            rows.append(" ".join([window, *map(str, geometry), title.strip()]))
    return rows


TOOLS: dict = {}
SCHEMA_TYPES = {"int": "integer", "float": "number", "str": "string"}


def tool(description: str):
    def register(function):
        count = function.__code__.co_argcount
        names = function.__code__.co_varnames[:count]
        required = names[: count - len(function.__defaults__ or ())]
        properties = {
            name: {"type": SCHEMA_TYPES[function.__annotations__[name]]}
            for name in names
        }
        schema = {
            "type": "object",
            "properties": properties,
            "required": list(required),
        }
        entry = {
            "name": function.__name__,
            "description": description,
            "inputSchema": schema,
        }
        TOOLS[function.__name__] = (function, entry)
        return function

    return register


def option(table: dict[str, str], value: str, name: str) -> str:
    if value not in table:
        raise ValueError(f"{name} must be one of: {', '.join(table)}")
    return table[value]


def require_answer(screen: str) -> None:
    try:
        done = subprocess.run(
            ["xdpyinfo", "-display", screen],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"Screen {screen} did not answer within 30 seconds."
        ) from None
    if done.returncode != 0:
        raise RuntimeError(f"Screen {screen} does not accept connections.")


@tool(
    "Get this session's screen. Call it before you start a GUI app. The reply gives DISPLAY, tells "
    "you how shell commands reach the screen, and tells a person how to watch it."
)
def screen_info() -> str:
    if SHARED_DISPLAY:
        require_answer(SHARED_DISPLAY)
        return f"Shared screen DISPLAY={SHARED_DISPLAY}."
    mine = current_space()
    screen, port, host = mine["display"], mine["port"], os.uname().nodename
    require_answer(screen)
    return with_notices(
        f"Private screen {mine['n']}, DISPLAY={screen}. Run `echo $DISPLAY` in your next shell. If "
        f"it differs, start GUI commands with DISPLAY={screen}. To watch, run "
        f"`ssh -L {port}:localhost:{port} {host}`, open vnc://localhost:{port}, and use the "
        "password that `nue-space password` prints. The screen closes 30 minutes after this "
        "session ends."
    )


@tool(
    "Take a screenshot of the full 1440x900 screen. The other tools use its pixel coordinates. The "
    "bar at the bottom lists the open windows and highlights the one that receives keys."
)
def screenshot():
    before = {} if SHARED_DISPLAY else current_space()
    image = Image(
        run("import", "-window", "root", "-define", "png:compression-level=1", "png:-")
    )
    if SHARED_DISPLAY:
        return image
    hint = ""
    try:
        if not client_windows():
            hint = (
                f"No app windows are open on {before['display']}. Check that the app started with "
                f"DISPLAY={before['display']}."
            )
    except (RuntimeError, OSError, subprocess.SubprocessError):
        pass
    if current_space() != before:
        raise RuntimeError(
            with_notices("The screen changed during the screenshot. Take another.")
        )
    note = with_notices(hint)
    return [image, note] if note else image


def move_mouse(x: int, y: int, *then: str) -> str:
    with mouse_lock:
        run("xdotool", "mousemove", str(x), str(y), *then)
    return with_notices()


@tool(
    "Move the mouse to (x, y) and click. button is left, middle, or right. count=2 is a double "
    "click."
)
def click(x: int, y: int, button: str = "left", count: int = 1) -> str:
    number = option(BUTTONS, button, "button")
    reply = move_mouse(x, y, "click", "--repeat", str(count), number)
    try:
        run(sys.executable, "-IS", WAIT_BUTTON, number, timeout=15)
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            "The click did not reach the app within 15 seconds. Check the focus before you type."
        ) from None
    return reply


@tool("Move the mouse to (x, y) without a click, for example to open a hover menu.")
def move(x: int, y: int) -> str:
    return move_mouse(x, y)


@tool("Drag with the left mouse button from (x1, y1) to (x2, y2).")
def drag(x1: int, y1: int, x2: int, y2: int) -> str:
    pause = ("sleep", MOTION_PAUSE)
    middle = ("mousemove", str((x1 + x2) // 2), str((y1 + y2) // 2), *pause)
    arrival: list[str] = []
    for x in (abs(x2 - 2), abs(x2 - 1), x2):
        arrival += ["mousemove", str(x), str(y2), *pause]
    return move_mouse(
        x1, y1, "mousedown", "1", *pause, *middle, *arrival, "mouseup", "1"
    )


def type_keys(text: str) -> None:
    run("xdotool", "type", "--delay", "12", "--", text, timeout=30 + len(text) / 30)


def set_keycodes(codes: list[str], names: list[str]) -> None:
    changes: list[str] = []
    for code, name in zip(codes, names):
        changes += ["-e", f"keycode {code} = {name}"]
    if changes:
        run("xmodmap", *changes)


def keymap() -> str:
    return run("xmodmap", "-pke").decode(errors="replace")


def chunk_length(text: str, capacity: int) -> tuple[int, list[str]]:
    mapped: list[str] = []
    for index, character in enumerate(text):
        if character <= LAST_CONTROL or character in mapped:
            continue
        if len(mapped) == capacity:
            return index, mapped
        mapped.append(character)
    return len(text), mapped


def type_with_spare_keys(text: str) -> None:
    spare = re.findall(r"^keycode +(\d+) =\s*$", keymap(), re.MULTILINE)
    if not spare:
        raise RuntimeError(
            "This screen has no spare keys for characters outside ASCII."
        )
    used = 0
    try:
        while text:
            end, characters = chunk_length(text, len(spare))
            used = max(used, len(characters))
            set_keycodes(spare, [f"U{ord(character):04X}" for character in characters])
            time.sleep(KEYMAP_SETTLE)
            type_keys(text[:end])
            time.sleep(KEYMAP_SETTLE)
            text = text[end:]
    finally:
        set_keycodes(spare, [""] * used)


@tool(
    "Type text into the window that has the focus. A line break presses Return, so it can submit a "
    "form."
)
def type_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\n", "\r")
    with keyboard_lock:
        if text.isascii() or SHARED_DISPLAY:
            type_keys(text)
        else:
            type_with_spare_keys(text)
    return with_notices()


def without_alt(keys: str) -> str:
    if not ALT_KEYS.search(keys):
        return keys
    codes = keymap()

    def keycode(match: re.Match) -> str:
        found = re.search(rf"^keycode +(\d+) = {match[0]}\b", codes, re.MULTILINE)
        return found[1] if found else match[0]

    return ALT_KEYS.sub(keycode, keys)


@tool(
    'Press keys, in xdotool syntax: "Return", "ctrl+l", "alt+Tab". Separate keys with spaces to '
    'press them in order: "ctrl+a BackSpace".'
)
def key(keys: str) -> str:
    with keyboard_lock:
        run("xdotool", "key", "--", *without_alt(keys).split())
    return with_notices()


@tool(
    "Scroll at (x, y). direction is up, down, left, or right. amount is the number of steps."
)
def scroll(x: int, y: int, direction: str = "down", amount: int = 3) -> str:
    wheel = option(WHEEL, direction, "direction")
    return move_mouse(x, y, "click", "--repeat", str(amount), wheel)


@tool("List the app windows on this screen as: id, x, y, width, height, title.")
def windows() -> str:
    rows = app_windows()
    if rows is None:
        return with_notices("No windows yet. The screen is still starting.")
    return with_notices("\n".join(rows) or "No windows.")


@tool(
    "Open a URL in a new Google Chrome window. Each private screen has its own Chrome profile."
)
def open_url(url: str) -> str:
    profile = []
    if not SHARED_DISPLAY:
        profile = [f"--user-data-dir={CACHE_DIR}/{current_space()['n']}/chrome"]
    spawn([*CHROME, *profile, "--new-window", "--", url])
    return with_notices("Opened. Wait for the page to load, then take a screenshot.")


@tool(
    "Start a GUI program on this screen without waiting for it. The command runs in a login shell "
    'in your working directory, for example "xterm".'
)
def launch(command: str) -> str:
    unit = spawn(["bash", "-lc", command])
    return with_notices(
        f"Started. Read its output with: journalctl --user -u {unit}"
        if unit
        else "Started."
    )


@tool("Wait for a page or an app, for up to 30 seconds.")
def wait(seconds: float = 1.0) -> str:
    time.sleep(min(max(seconds, 0.0), LONGEST_WAIT))
    return with_notices()


def send(message: dict) -> None:
    with output_lock:
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()


def content_block(item) -> dict:
    if isinstance(item, Image):
        data = base64.b64encode(item.data).decode()
        return {"type": "image", "data": data, "mimeType": "image/png"}
    return {"type": "text", "text": str(item)}


def adopt_thread(params: dict) -> None:
    thread = (params.get("_meta") or {}).get("threadId")
    if thread and not session["key"]:
        session["key"] = re.sub(r"[^A-Za-z0-9-]", "", str(thread))[:64]


def failure(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def call_tool(request_id, params: dict) -> None:
    result = failure("The tool stopped unexpectedly.")
    try:
        adopt_thread(params)
        name = params.get("name")
        if name not in TOOLS:
            raise ValueError(f"unknown tool {name!r}")
        value = TOOLS[name][0](**(params.get("arguments") or {}))
        items = value if isinstance(value, list) else [value]
        result = {"content": [content_block(item) for item in items]}
    except TOOL_ERRORS as error:
        result = failure(f"{type(error).__name__}: {error}")
    finally:
        send({"jsonrpc": "2.0", "id": request_id, "result": result})


def answer(method: str, params: dict) -> dict | None:
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "desktop", "version": "1"},
            "instructions": SHARED_INSTRUCTIONS
            if SHARED_DISPLAY
            else PRIVATE_INSTRUCTIONS,
        }
    if method == "tools/list":
        return {"tools": [entry for _, entry in TOOLS.values()]}
    if method == "ping":
        return {}
    return None


def serve() -> None:
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict):
            continue
        request_id, method = message.get("id"), message.get("method")
        if request_id is None or method is None:
            continue
        params = message.get("params") or {}
        if method == "tools/call":
            worker = threading.Thread(
                target=call_tool, args=(request_id, params), daemon=True
            )
            worker.start()
            continue
        result = answer(method, params)
        if result is None:
            error = {"code": -32601, "message": f"method {method} is not supported"}
            send({"jsonrpc": "2.0", "id": request_id, "error": error})
        else:
            send({"jsonrpc": "2.0", "id": request_id, "result": result})


if __name__ == "__main__":
    serve()
