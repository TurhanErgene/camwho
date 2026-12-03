# camwho

Find hidden cameras around you: in an Airbnb, a hotel room, a changing room.
One Python file, no dependencies. Windows, macOS and Linux.

![camwho scanning a network, then hunting a camera by signal strength (demo network)](demo.gif)

```
camwho            # scan the Wi-Fi you're on for devices that act like cameras
camwho hunt       # walk around: a live warmer/colder meter for camera-like Wi-Fi signals
```

```
camwho 1.0.0 · scanning 192.168.1.0/24 (you are 192.168.1.23)
  192.168.1.1    A4:2B:B0:11:22:33  ok
  192.168.1.37   C0:56:E3:12:9A:4F  ⚠ LIKELY CAMERA
                   └ answers as a camera (ONVIF camera)
                   └ port 554 open: RTSP video stream
                   └ camera maker: Hikvision
  192.168.1.52   24:0A:C4:88:01:7C  ? check it
                   └ chip used in cheap cameras: Espressif (ESP32/ESP8266)

⚠ 1 likely camera on this network. Run `camwho hunt` and walk around to find it.
```

## Install

```bash
curl -O https://raw.githubusercontent.com/TurhanErgene/camwho/main/camwho.py
python3 camwho.py
```

or `pip install git+https://github.com/TurhanErgene/camwho` (adds a `camwho` command).

## How it works

**`camwho` (scan)** checks every device on the network you're connected to:

1. **Who's here:** it sends one tiny packet to every address so your computer learns each device's MAC address.
2. **Who made it:** the first half of a MAC address names the maker. camwho carries a list taken from the
   official IEEE registry: companies that mainly make cameras (Hikvision, Dahua, Reolink, Wyze, Axis, …) and
   cheap Wi-Fi chips found in many tiny cameras (Espressif, Beken, Ingenic, …).
3. **Are you a camera?** it sends the standard camera discovery message (ONVIF WS-Discovery). Most IP cameras answer.
4. **Video ports:** it knocks on ports cameras use: 554/8554 (RTSP video streams, confirmed with a real RTSP
   request), 8000 (Hikvision), 37777 (Dahua), 34567 (XMEye DVRs).

Each clue adds points. 3 or more = **likely camera**, 1–2 = **check it**.

**`camwho hunt`** reads the signal strength of every Wi-Fi network near you, every 2 seconds. Many cheap
cameras broadcast their own Wi-Fi for setup, so camwho highlights camera-like networks (by name and maker)
and shows **▲ WARMER / ▼ colder** as you walk. Follow one network with `camwho hunt --ssid NAME`.

## What it can't do (read this)

- It only sees **network** cameras. A camera that records to an SD card with no radio is invisible to it.
  Check smoke detectors, chargers, clocks and anything pointing at the bed or shower, and use your phone's
  flashlight to look for a lens glint.
- Devices with a **private/random MAC** hide their maker; camwho tells you when it sees one.
- A camera on a **different network** (e.g. a hidden second router or mobile data) won't show up in `scan`;
  `hunt` can still catch its Wi-Fi if it broadcasts one.
- "Check it" isn't proof: the same cheap chips are in smart plugs and bulbs.
- Only scan networks you're allowed to use.

## Options

```
camwho [scan] [--subnet 192.168.1.0/24] [--no-ports] [--json]
camwho hunt [--ssid NAME_OR_BSSID] [--interval 2]
```

macOS: `hunt` may need Location access for your terminal app (System Settings → Privacy → Location Services).
Linux: `hunt` uses NetworkManager (`nmcli`).

## License

MIT. Made by [@pwn.the.system](https://instagram.com/pwn.the.system).
