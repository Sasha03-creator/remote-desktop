import asyncio
import json
import pyautogui
import websockets

pyautogui.FAILSAFE = False
SCREEN_W, SCREEN_H = pyautogui.size()

KEY_MAP = {
    "Enter": "enter",
    "Backspace": "backspace",
    "Tab": "tab",
    "Escape": "esc",
    " ": "space",
    "ArrowUp": "up",
    "ArrowDown": "down",
    "ArrowLeft": "left",
    "ArrowRight": "right",
    "Delete": "delete",
}

async def handler(websocket):
    print("Stránka připojena k OS bridge.")
    async for raw in websocket:
        msg = json.loads(raw)
        t = msg.get("type")

        if t == "move":
            x = int(msg["x"] * SCREEN_W)
            y = int(msg["y"] * SCREEN_H)
            pyautogui.moveTo(x, y)

        elif t == "click":
            x = int(msg["x"] * SCREEN_W)
            y = int(msg["y"] * SCREEN_H)
            btn = msg.get("button", "left")
            pyautogui.click(x, y, button=btn)

        elif t == "scroll":
            dy = int(msg.get("dy", 0))
            if dy:
                pyautogui.scroll(-dy * 120)

        elif t == "key":
            key = msg.get("key", "")
            mapped = KEY_MAP.get(key)
            if mapped:
                pyautogui.press(mapped)
            elif len(key) == 1:
                pyautogui.write(key)

async def main():
    async with websockets.serve(handler, "localhost", 8765):
        print("OS bridge běží na ws://localhost:8765")
        await asyncio.Future()

if __name__ == "__main__":
    asyncio.run(main())