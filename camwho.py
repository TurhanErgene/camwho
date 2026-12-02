#!/usr/bin/env python3
"""camwho: find hidden cameras around you.

  camwho            scan the Wi-Fi you're on for devices that act like cameras
  camwho hunt       walk around: a live warmer/colder meter for camera-like Wi-Fi signals nearby

One file, no dependencies, Python 3.8+. Windows, macOS and Linux.
Only scan networks you're allowed to use. camwho finds network cameras; it cannot see a camera that
records to an SD card without any radio. See the README for what it can and can't do.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import uuid

__version__ = "1.0.0"

# Maker prefixes (first 3 bytes of a MAC address), filtered from the IEEE OUI registry.
# strong = companies that mainly make cameras; weak = cheap Wi-Fi chips found in many tiny cameras (and other gadgets).
OUI = {"strong":{"0002D1":"Vivotek","0003C5":"Mobotix","000918":"Hanwha / Samsung Techwin","001F54":"Lorex","00408C":"Axis","00651E":"Amcrest","00B463":"Ring","00BC99":"Hikvision","040312":"Hikvision","04EECD":"Hikvision","083BC1":"Hikvision","08524E":"Yi Technology","085411":"Hikvision","08A189":"Hikvision","08CC81":"Hikvision","08EDED":"Dahua","0C75D2":"Hikvision","0CA64C":"EZVIZ","1012FB":"Hikvision","14A78B":"Dahua","14BA88":"Uniview","183C98":"Yi Technology","1868CB":"Hikvision","187F88":"Ring","188025":"Hikvision","1CC316":"Milesight","202C05":"Dahua","20BBBC":"EZVIZ","240F9B":"Hikvision","2428FD":"Hikvision","242BD6":"Ring","2432AE":"Hikvision","244845":"Hikvision","24526A":"Dahua","24B105":"Hikvision","24E124":"Milesight","2857BE":"Hikvision","2CA59C":"Hikvision","2CAA8E":"Wyze","30DDAA":"Dahua","340962":"Hikvision","343EA4":"Ring","34C6DD":"EZVIZ","38AF29":"Dahua","38F25D":"EZVIZ","3C1BF8":"Hikvision","3CDA6D":"Tiandy","3CE36B":"Dahua","3CEF8C":"Dahua","407AA4":"Dahua","40ACBF":"Hikvision","40B570":"Hikvision","4419B6":"Hikvision","4447CC":"Hikvision","44A642":"Hikvision","44B423":"Hanwha / Samsung Techwin","486264":"Arlo","48785B":"Hikvision","48EA63":"Uniview","4C11BF":"Dahua","4C1F86":"Hikvision","4C62DF":"Hikvision","4C99E8":"Dahua","4CBD8F":"Hikvision","4CF5DC":"Hikvision","50E467":"Ring","50E538":"Hikvision","548C81":"Hikvision","54C415":"Hikvision","54D60D":"EZVIZ","54E019":"Ring","5803FB":"Hikvision","5850ED":"Hikvision","5870C6":"Yi Technology","588FCF":"EZVIZ","5C345B":"Hikvision","5C475E":"Ring","5CF51A":"Dahua","64244D":"EZVIZ","649A63":"Ring","64DB8B":"Hikvision","64F2FB":"EZVIZ","64FD29":"Dahua","686DBC":"Hikvision","6C1C71":"Dahua","6CF17E":"Uniview","743FC2":"Hikvision","74C929":"Dahua","78A6A0":"EZVIZ","78C1AE":"EZVIZ","7C78B2":"Wyze","80482C":"Wyze","80489F":"Hikvision","807C62":"Hikvision","80BEAF":"Hikvision","80F5AE":"Hikvision","849459":"Hikvision","849A40":"Hikvision","88263F":"Uniview","88DE39":"Hikvision","8C1D55":"Hanwha / Samsung Techwin","8C22D2":"Hikvision","8CE748":"Hikvision","8CE9B4":"Dahua","9002A9":"Dahua","90486C":"Ring","94E1AC":"Hikvision","94EC13":"EZVIZ","988B0A":"Hikvision","989DE5":"Hikvision","98DF82":"Hikvision","98F112":"Hikvision","98F9CC":"Dahua","9C1463":"Dahua","9C7613":"Ring","9C8ECD":"Amcrest","A06032":"Amcrest","A0BD1D":"Dahua","A0FF0C":"Hikvision","A41162":"Arlo","A41437":"Hikvision","A42902":"Hikvision","A44BD9":"Hikvision","A4A459":"Hikvision","A4D5C2":"Hikvision","A8CA87":"Dahua","AC1C26":"EZVIZ","AC9FC3":"Ring","ACB92F":"Hikvision","ACCB51":"Hikvision","ACCC8E":"Axis","B0FF0D":"Hikvision","B44C3B":"Dahua","B4A382":"Hikvision","B8A44F":"Axis","BC2978":"Hikvision","BC325F":"Dahua","BC516C":"Tiandy","BC51FE":"Swann","BC5E33":"Hikvision","BC9B5E":"Hikvision","BCAD28":"Hikvision","BCBAC2":"Hikvision","C0395A":"Dahua","C0517E":"Hikvision","C056E3":"Hikvision","C06DED":"Hikvision","C0BA1F":"Milesight","C42F90":"Hikvision","C47905":"Uniview","C4AAC4":"Dahua","C4DBAD":"Ring","C8A702":"Hikvision","CC13F3":"Hikvision","CC3BFB":"Ring","D03F27":"Wyze","D4430E":"Dahua","D4E853":"Hikvision","DC07F8":"Hikvision","DCD26A":"Hikvision","E02EFE":"Dahua","E0508B":"Dahua","E0BAAD":"Hikvision","E0CA3C":"Hikvision","E0DF13":"Hikvision","E4246C":"Dahua","E43022":"Hanwha / Samsung Techwin","E4D58B":"Hikvision","E4E66C":"Tiandy","E82725":"Axis","E8A0ED":"Hikvision","EC71DB":"Reolink","EC97E0":"EZVIZ","ECA971":"Hikvision","ECC89C":"Hikvision","F0C88B":"Wyze","F47018":"EZVIZ","F4B1C2":"Dahua","F84DFC":"Hikvision","F8CE07":"Dahua","FC2422":"EZVIZ","FC5F49":"Dahua","FC9C98":"Arlo","FC9FFD":"Hikvision","FCB69D":"Dahua"},"weak":{"000381":"Ingenic","00337A":"Tuya","004B12":"Espressif (ESP32/ESP8266)","007007":"Espressif (ESP32/ESP8266)","009D85":"SigmaStar","00FB4A":"Espressif (ESP32/ESP8266)","048308":"Espressif (ESP32/ESP8266)","04B247":"Espressif (ESP32/ESP8266)","083A8D":"Espressif (ESP32/ESP8266)","083AF2":"Espressif (ESP32/ESP8266)","087683":"AltoBeam","089272":"Espressif (ESP32/ESP8266)","08A6F7":"Espressif (ESP32/ESP8266)","08AD0A":"Espressif (ESP32/ESP8266)","08B61F":"Espressif (ESP32/ESP8266)","08D1F9":"Espressif (ESP32/ESP8266)","08EA40":"Shenzhen Bilian","08F9E0":"Espressif (ESP32/ESP8266)","0C4EA0":"Espressif (ESP32/ESP8266)","0C8473":"Bouffalo Lab","0C8B95":"Espressif (ESP32/ESP8266)","0C8C24":"Shenzhen Bilian","0CB815":"Espressif (ESP32/ESP8266)","0CCF89":"Shenzhen Bilian","0CDC7E":"Espressif (ESP32/ESP8266)","10003B":"Espressif (ESP32/ESP8266)","10061C":"Espressif (ESP32/ESP8266)","101EDA":"Ingenic","1020BA":"Espressif (ESP32/ESP8266)","1051DB":"Espressif (ESP32/ESP8266)","10521C":"Espressif (ESP32/ESP8266)","105A17":"Tuya","1091A8":"Espressif (ESP32/ESP8266)","1097BD":"Espressif (ESP32/ESP8266)","10A4BE":"Shenzhen Bilian","10A85B":"Espressif (ESP32/ESP8266)","10B41D":"Espressif (ESP32/ESP8266)","10BDA3":"Espressif (ESP32/ESP8266)","10D561":"Tuya","140808":"Espressif (ESP32/ESP8266)","140A02":"Shenzhen Bilian","142B2F":"Espressif (ESP32/ESP8266)","14335C":"Espressif (ESP32/ESP8266)","145D34":"Shenzhen Bilian","146393":"Espressif (ESP32/ESP8266)","146B9C":"Shenzhen Bilian","14C19F":"Espressif (ESP32/ESP8266)","14C9CF":"SigmaStar","1869D8":"Tuya","188B0E":"Espressif (ESP32/ESP8266)","18B905":"Bouffalo Lab","18DE50":"Tuya","18FE34":"Espressif (ESP32/ESP8266)","1C2904":"Espressif (ESP32/ESP8266)","1C6465":"Espressif (ESP32/ESP8266)","1C6920":"Espressif (ESP32/ESP8266)","1C784B":"Bouffalo Lab","1C8B84":"Espressif (ESP32/ESP8266)","1C8F57":"Espressif (ESP32/ESP8266)","1C90FF":"Tuya","1C9DC2":"Espressif (ESP32/ESP8266)","1CC3AB":"Espressif (ESP32/ESP8266)","1CDBD4":"Espressif (ESP32/ESP8266)","1CE4CB":"Espressif (ESP32/ESP8266)","202565":"Espressif (ESP32/ESP8266)","203233":"Shenzhen Bilian","2043A8":"Espressif (ESP32/ESP8266)","20500D":"Espressif (ESP32/ESP8266)","206EF1":"Espressif (ESP32/ESP8266)","2098ED":"AltoBeam","209BA9":"Espressif (ESP32/ESP8266)","20D5C2":"Espressif (ESP32/ESP8266)","20E5A4":"Espressif (ESP32/ESP8266)","20E7C8":"Espressif (ESP32/ESP8266)","20F1B2":"Tuya","20F41B":"Shenzhen Bilian","240AC4":"Espressif (ESP32/ESP8266)","241407":"SigmaStar","244CAB":"Espressif (ESP32/ESP8266)","24587C":"Espressif (ESP32/ESP8266)","245D5B":"Bouffalo Lab","2462AB":"Espressif (ESP32/ESP8266)","246F28":"Espressif (ESP32/ESP8266)","248602":"Bouffalo Lab","249494":"Bouffalo Lab","24A160":"Espressif (ESP32/ESP8266)","24B2DE":"Espressif (ESP32/ESP8266)","24D7EB":"Espressif (ESP32/ESP8266)","24DCC3":"Espressif (ESP32/ESP8266)","24EC4A":"Espressif (ESP32/ESP8266)","2805A5":"Espressif (ESP32/ESP8266)","28372F":"Espressif (ESP32/ESP8266)","28562F":"Espressif (ESP32/ESP8266)","288485":"Espressif (ESP32/ESP8266)","28BBED":"Bouffalo Lab","28F366":"Shenzhen Bilian","2C1DBB":"Tuya","2C3AE8":"Espressif (ESP32/ESP8266)","2CB471":"Tuya","2CBCBB":"Espressif (ESP32/ESP8266)","2CC3E6":"Shenzhen Bilian","2CCC7A":"AltoBeam","2CD8DE":"AltoBeam","2CF432":"Espressif (ESP32/ESP8266)","3030F9":"Espressif (ESP32/ESP8266)","30487D":"Tuya","3076F5":"Espressif (ESP32/ESP8266)","307BC9":"Shenzhen Bilian","308398":"Espressif (ESP32/ESP8266)","30AEA4":"Espressif (ESP32/ESP8266)","30BE29":"AltoBeam","30C6F7":"Espressif (ESP32/ESP8266)","30C922":"Espressif (ESP32/ESP8266)","30E8B9":"Espressif (ESP32/ESP8266)","30EDA0":"Espressif (ESP32/ESP8266)","345F45":"Espressif (ESP32/ESP8266)","347DE4":"Shenzhen Bilian","348518":"Espressif (ESP32/ESP8266)","34865D":"Espressif (ESP32/ESP8266)","349454":"Espressif (ESP32/ESP8266)","34987A":"Espressif (ESP32/ESP8266)","34987C":"AltoBeam","34AB95":"Espressif (ESP32/ESP8266)","34B472":"Espressif (ESP32/ESP8266)","34B7DA":"Espressif (ESP32/ESP8266)","34C934":"Espressif (ESP32/ESP8266)","34CDB0":"Espressif (ESP32/ESP8266)","380146":"Shenzhen Bilian","38182B":"Espressif (ESP32/ESP8266)","381F8D":"Tuya","382CE5":"Tuya","383E51":"Espressif (ESP32/ESP8266)","3844BE":"Espressif (ESP32/ESP8266)","3854F5":"AltoBeam","387707":"AltoBeam","387ACC":"Shenzhen Bilian","38A5C9":"Tuya","38BEAB":"AltoBeam","38EFE3":"Ingenic","3C0B59":"Tuya","3C0D0D":"Espressif (ESP32/ESP8266)","3C0F02":"Espressif (ESP32/ESP8266)","3C3300":"Shenzhen Bilian","3C6105":"Espressif (ESP32/ESP8266)","3C71BF":"Espressif (ESP32/ESP8266)","3C8427":"Espressif (ESP32/ESP8266)","3C8A1F":"Espressif (ESP32/ESP8266)","3CDC75":"Espressif (ESP32/ESP8266)","3CE255":"Espressif (ESP32/ESP8266)","3CE90E":"Espressif (ESP32/ESP8266)","4022D8":"Espressif (ESP32/ESP8266)","402BD6":"Espressif (ESP32/ESP8266)","404CCA":"Espressif (ESP32/ESP8266)","409151":"Espressif (ESP32/ESP8266)","40F520":"Espressif (ESP32/ESP8266)","4401BB":"Shenzhen Bilian","441793":"Espressif (ESP32/ESP8266)","441BF6":"Espressif (ESP32/ESP8266)","441D64":"Espressif (ESP32/ESP8266)","44291E":"AltoBeam","44334C":"Shenzhen Bilian","4472AC":"AltoBeam","447B30":"Espressif (ESP32/ESP8266)","44B176":"Espressif (ESP32/ESP8266)","44BD8D":"Espressif (ESP32/ESP8266)","44D47F":"Ingenic","4827E2":"Espressif (ESP32/ESP8266)","4831B7":"Espressif (ESP32/ESP8266)","483FDA":"Espressif (ESP32/ESP8266)","485519":"Espressif (ESP32/ESP8266)","489D31":"Espressif (ESP32/ESP8266)","48A4FD":"AltoBeam","48AFF3":"Espressif (ESP32/ESP8266)","48CA43":"Espressif (ESP32/ESP8266)","48D01C":"AltoBeam","48E729":"Espressif (ESP32/ESP8266)","48F6EE":"Espressif (ESP32/ESP8266)","4C11AE":"Espressif (ESP32/ESP8266)","4C2F7B":"AltoBeam","4C37DE":"AltoBeam","4C60BA":"AltoBeam","4C7525":"Espressif (ESP32/ESP8266)","4C8421":"Espressif (ESP32/ESP8266)","4CA03D":"Bouffalo Lab","4CA919":"Tuya","4CC382":"Espressif (ESP32/ESP8266)","4CEBD6":"Espressif (ESP32/ESP8266)","500291":"Espressif (ESP32/ESP8266)","50787D":"Espressif (ESP32/ESP8266)","507B91":"SigmaStar","508A06":"Tuya","508BB9":"Tuya","50EE9B":"AltoBeam","5414E9":"AltoBeam","5416A5":"Espressif (ESP32/ESP8266)","541BE6":"AltoBeam","542B88":"Espressif (ESP32/ESP8266)","543204":"Espressif (ESP32/ESP8266)","5443B2":"Espressif (ESP32/ESP8266)","545AA6":"Espressif (ESP32/ESP8266)","547AF4":"Bouffalo Lab","547F54":"Ingenic","549C6A":"Shenzhen Bilian","549DEA":"Espressif (ESP32/ESP8266)","54E140":"Ingenic","54EF33":"Shenzhen Bilian","582ABD":"Espressif (ESP32/ESP8266)","582BD3":"Espressif (ESP32/ESP8266)","588C81":"Espressif (ESP32/ESP8266)","58B145":"Espressif (ESP32/ESP8266)","58BF25":"Espressif (ESP32/ESP8266)","58C587":"AltoBeam","58CF79":"Espressif (ESP32/ESP8266)","58E6C5":"Espressif (ESP32/ESP8266)","5C013B":"Espressif (ESP32/ESP8266)","5C4EEE":"AltoBeam","5CCF7F":"Espressif (ESP32/ESP8266)","600194":"Espressif (ESP32/ESP8266)","6055F9":"Espressif (ESP32/ESP8266)","6056EE":"AltoBeam","60DC81":"AltoBeam","60FB00":"Shenzhen Bilian","647084":"AltoBeam","648914":"Espressif (ESP32/ESP8266)","64B708":"Espressif (ESP32/ESP8266)","64E833":"Espressif (ESP32/ESP8266)","680947":"Espressif (ESP32/ESP8266)","6825DD":"Espressif (ESP32/ESP8266)","6848B4":"AltoBeam","685377":"Bouffalo Lab","68572D":"Tuya","686725":"Espressif (ESP32/ESP8266)","689DD2":"Espressif (ESP32/ESP8266)","68B6B3":"Espressif (ESP32/ESP8266)","68C63A":"Espressif (ESP32/ESP8266)","68EE8F":"Espressif (ESP32/ESP8266)","68FE71":"Espressif (ESP32/ESP8266)","6C221A":"AltoBeam","6C2FA0":"Espressif (ESP32/ESP8266)","6C3DD8":"Espressif (ESP32/ESP8266)","6CA613":"AltoBeam","6CB456":"Espressif (ESP32/ESP8266)","6CC4AF":"Espressif (ESP32/ESP8266)","6CC840":"Espressif (ESP32/ESP8266)","6CD552":"Shenzhen Bilian","6CE210":"Espressif (ESP32/ESP8266)","70039F":"Espressif (ESP32/ESP8266)","70041D":"Espressif (ESP32/ESP8266)","704BCA":"Espressif (ESP32/ESP8266)","70879E":"Beken","708976":"Tuya","70AF09":"Espressif (ESP32/ESP8266)","70B8F6":"Espressif (ESP32/ESP8266)","744DBD":"Espressif (ESP32/ESP8266)","7488A8":"Bouffalo Lab","748927":"Espressif (ESP32/ESP8266)","74EE2A":"Shenzhen Bilian","781C3C":"Espressif (ESP32/ESP8266)","782184":"Espressif (ESP32/ESP8266)","782288":"Shenzhen Bilian","78421C":"Espressif (ESP32/ESP8266)","78E36D":"Espressif (ESP32/ESP8266)","78EE4C":"Espressif (ESP32/ESP8266)","78F13B":"AltoBeam","7C0C5F":"Espressif (ESP32/ESP8266)","7C2C67":"Espressif (ESP32/ESP8266)","7C3E82":"Bouffalo Lab","7C4FAD":"Espressif (ESP32/ESP8266)","7C7398":"Espressif (ESP32/ESP8266)","7C87CE":"Espressif (ESP32/ESP8266)","7C9EBD":"Espressif (ESP32/ESP8266)","7CA7B0":"Shenzhen Bilian","7CAADE":"AltoBeam","7CB94C":"Bouffalo Lab","7CD544":"Espressif (ESP32/ESP8266)","7CDFA1":"Espressif (ESP32/ESP8266)","7CE8B1":"Espressif (ESP32/ESP8266)","7CF666":"Tuya","801A23":"AltoBeam","80456B":"Espressif (ESP32/ESP8266)","8053E0":"Espressif (ESP32/ESP8266)","80646F":"Espressif (ESP32/ESP8266)","80647C":"Tuya","806599":"Espressif (ESP32/ESP8266)","806A34":"Bouffalo Lab","806DDE":"Beken","807D3A":"Espressif (ESP32/ESP8266)","80B54E":"Espressif (ESP32/ESP8266)","80E869":"AltoBeam","80F1B2":"Espressif (ESP32/ESP8266)","80F3DA":"Espressif (ESP32/ESP8266)","840D8E":"Espressif (ESP32/ESP8266)","841FE8":"Espressif (ESP32/ESP8266)","847AB6":"AltoBeam","84C7BB":"Espressif (ESP32/ESP8266)","84CCA8":"Espressif (ESP32/ESP8266)","84E342":"Tuya","84F03B":"Espressif (ESP32/ESP8266)","84F3EB":"Espressif (ESP32/ESP8266)","84F703":"Espressif (ESP32/ESP8266)","84FC14":"Shenzhen Bilian","84FCE6":"Espressif (ESP32/ESP8266)","8813BF":"Espressif (ESP32/ESP8266)","881EC8":"Bouffalo Lab","88287D":"AltoBeam","88492D":"Shenzhen Bilian","8856A6":"Espressif (ESP32/ESP8266)","885721":"Espressif (ESP32/ESP8266)","889E9A":"AltoBeam","88F155":"Espressif (ESP32/ESP8266)","8C4598":"Espressif (ESP32/ESP8266)","8C4B14":"Espressif (ESP32/ESP8266)","8C4F00":"Espressif (ESP32/ESP8266)","8C5C53":"AltoBeam","8C8C29":"Espressif (ESP32/ESP8266)","8C94DF":"Espressif (ESP32/ESP8266)","8CAAB5":"Espressif (ESP32/ESP8266)","8CBFEA":"Espressif (ESP32/ESP8266)","8CCE4E":"Espressif (ESP32/ESP8266)","8CE807":"Bouffalo Lab","8CFD49":"Espressif (ESP32/ESP8266)","901506":"Espressif (ESP32/ESP8266)","90314B":"AltoBeam","90380C":"Espressif (ESP32/ESP8266)","90649B":"Espressif (ESP32/ESP8266)","907069":"Espressif (ESP32/ESP8266)","9097D5":"Espressif (ESP32/ESP8266)","90B339":"Espressif (ESP32/ESP8266)","90DA72":"Espressif (ESP32/ESP8266)","90E5B1":"Espressif (ESP32/ESP8266)","943CC6":"Espressif (ESP32/ESP8266)","9451DC":"Espressif (ESP32/ESP8266)","9454C5":"Espressif (ESP32/ESP8266)","94A990":"Espressif (ESP32/ESP8266)","94B555":"Espressif (ESP32/ESP8266)","94B97E":"Espressif (ESP32/ESP8266)","94BA06":"Shenzhen Bilian","94C9F3":"Bouffalo Lab","94E686":"Espressif (ESP32/ESP8266)","94FF7D":"AltoBeam","9803CF":"Shenzhen Bilian","980818":"AltoBeam","983DAE":"Espressif (ESP32/ESP8266)","9887CC":"AltoBeam","9888E0":"Espressif (ESP32/ESP8266)","98A316":"Espressif (ESP32/ESP8266)","98A829":"AltoBeam","98C377":"Espressif (ESP32/ESP8266)","98CDAC":"Espressif (ESP32/ESP8266)","98F4AB":"Espressif (ESP32/ESP8266)","9C139E":"Espressif (ESP32/ESP8266)","9C1C37":"AltoBeam","9C2410":"Bouffalo Lab","9C96D5":"Espressif (ESP32/ESP8266)","9C9C1F":"Espressif (ESP32/ESP8266)","9C9E6E":"Espressif (ESP32/ESP8266)","9CCC01":"Espressif (ESP32/ESP8266)","9CE087":"Espressif (ESP32/ESP8266)","A020A6":"Espressif (ESP32/ESP8266)","A06025":"Espressif (ESP32/ESP8266)","A0764E":"Espressif (ESP32/ESP8266)","A085E3":"Espressif (ESP32/ESP8266)","A09208":"Tuya","A09F10":"Shenzhen Bilian","A0A3B3":"Espressif (ESP32/ESP8266)","A0B765":"Espressif (ESP32/ESP8266)","A0CA4A":"AltoBeam","A0DD6C":"Espressif (ESP32/ESP8266)","A0F262":"Espressif (ESP32/ESP8266)","A405FD":"Bouffalo Lab","A47B9D":"Espressif (ESP32/ESP8266)","A4CB8F":"Espressif (ESP32/ESP8266)","A4CF12":"Espressif (ESP32/ESP8266)","A4E57C":"Espressif (ESP32/ESP8266)","A4E972":"Espressif (ESP32/ESP8266)","A4EF15":"AltoBeam","A4F00F":"Espressif (ESP32/ESP8266)","A8032A":"Espressif (ESP32/ESP8266)","A81710":"Bouffalo Lab","A842E3":"Espressif (ESP32/ESP8266)","A84674":"Espressif (ESP32/ESP8266)","A848FA":"Espressif (ESP32/ESP8266)","A88055":"Tuya","A88646":"AltoBeam","A8AB18":"Tuya","A8B58E":"Shenzhen Bilian","A8DDBC":"Tuya","A8FD07":"Espressif (ESP32/ESP8266)","AC0BFB":"Espressif (ESP32/ESP8266)","AC0EAB":"Espressif (ESP32/ESP8266)","AC1518":"Espressif (ESP32/ESP8266)","AC276E":"Espressif (ESP32/ESP8266)","AC67B2":"Espressif (ESP32/ESP8266)","AC873F":"Bouffalo Lab","ACA213":"Shenzhen Bilian","ACA26A":"Espressif (ESP32/ESP8266)","ACA704":"Espressif (ESP32/ESP8266)","ACD074":"Espressif (ESP32/ESP8266)","ACD829":"Bouffalo Lab","ACEBE6":"Espressif (ESP32/ESP8266)","ACF878":"Tuya","B03FD3":"Espressif (ESP32/ESP8266)","B08184":"Espressif (ESP32/ESP8266)","B0A604":"Espressif (ESP32/ESP8266)","B0A732":"Espressif (ESP32/ESP8266)","B0B21C":"Espressif (ESP32/ESP8266)","B0CBD8":"Espressif (ESP32/ESP8266)","B40016":"Ingenic","B40ECF":"Bouffalo Lab","B43A45":"Espressif (ESP32/ESP8266)","B44116":"Espressif (ESP32/ESP8266)","B44735":"Espressif (ESP32/ESP8266)","B46DC2":"Shenzhen Bilian","B48A0A":"Espressif (ESP32/ESP8266)","B4A64A":"Espressif (ESP32/ESP8266)","B4BFE9":"Espressif (ESP32/ESP8266)","B4C2E0":"Bouffalo Lab","B4E62D":"Espressif (ESP32/ESP8266)","B4E842":"Bouffalo Lab","B4FBE3":"AltoBeam","B4FEB5":"Espressif (ESP32/ESP8266)","B8060D":"Tuya","B81F3F":"Espressif (ESP32/ESP8266)","B83DFB":"Bouffalo Lab","B87B4D":"Espressif (ESP32/ESP8266)","B8BB11":"Espressif (ESP32/ESP8266)","B8D61A":"Espressif (ESP32/ESP8266)","B8F009":"Espressif (ESP32/ESP8266)","B8F862":"Espressif (ESP32/ESP8266)","BC1926":"Espressif (ESP32/ESP8266)","BC351E":"Tuya","BCADAE":"AltoBeam","BCDDC2":"Espressif (ESP32/ESP8266)","BCFF4D":"Espressif (ESP32/ESP8266)","C02EDF":"AltoBeam","C049EF":"Espressif (ESP32/ESP8266)","C04E30":"Espressif (ESP32/ESP8266)","C05D89":"Espressif (ESP32/ESP8266)","C08A60":"AltoBeam","C0CDD6":"Espressif (ESP32/ESP8266)","C0F853":"Tuya","C43CB0":"Shenzhen Bilian","C44F33":"Espressif (ESP32/ESP8266)","C45878":"AltoBeam","C45BBE":"Espressif (ESP32/ESP8266)","C482E1":"Tuya","C49A90":"Espressif (ESP32/ESP8266)","C49E7E":"Espressif (ESP32/ESP8266)","C4D7FD":"Bouffalo Lab","C4D8D5":"Espressif (ESP32/ESP8266)","C4DD57":"Espressif (ESP32/ESP8266)","C4DEE2":"Espressif (ESP32/ESP8266)","C82B96":"Espressif (ESP32/ESP8266)","C82E18":"Espressif (ESP32/ESP8266)","C8478C":"Beken","C88541":"Espressif (ESP32/ESP8266)","C88A7B":"Espressif (ESP32/ESP8266)","C890A8":"Bouffalo Lab","C8C9A3":"Espressif (ESP32/ESP8266)","C8DA29":"Espressif (ESP32/ESP8266)","C8E713":"Bouffalo Lab","C8EA71":"Espressif (ESP32/ESP8266)","C8ED8B":"Espressif (ESP32/ESP8266)","C8F09E":"Espressif (ESP32/ESP8266)","C8FE0F":"Shenzhen Bilian","CC50E3":"Espressif (ESP32/ESP8266)","CC641A":"Shenzhen Bilian","CC68C7":"Espressif (ESP32/ESP8266)","CC7B5C":"Espressif (ESP32/ESP8266)","CC7E1F":"Espressif (ESP32/ESP8266)","CC8CBF":"Tuya","CC8DA2":"Espressif (ESP32/ESP8266)","CCBA97":"Espressif (ESP32/ESP8266)","CCDBA7":"Espressif (ESP32/ESP8266)","CCE732":"Espressif (ESP32/ESP8266)","D03110":"Ingenic","D032E7":"Tuya","D07CB2":"SigmaStar","D082E8":"Tuya","D082EB":"Tuya","D09AAF":"Espressif (ESP32/ESP8266)","D0A651":"AltoBeam","D0CF13":"Espressif (ESP32/ESP8266)","D0EF76":"Espressif (ESP32/ESP8266)","D40592":"Espressif (ESP32/ESP8266)","D48AFC":"Espressif (ESP32/ESP8266)","D48C49":"Espressif (ESP32/ESP8266)","D4A651":"Tuya","D4D4DA":"Espressif (ESP32/ESP8266)","D4E9F4":"Espressif (ESP32/ESP8266)","D4F98D":"Espressif (ESP32/ESP8266)","D8132A":"Espressif (ESP32/ESP8266)","D81F12":"Tuya","D82332":"Espressif (ESP32/ESP8266)","D83A36":"AltoBeam","D83BDA":"Espressif (ESP32/ESP8266)","D83EEB":"AltoBeam","D885AC":"Espressif (ESP32/ESP8266)","D8A01D":"Espressif (ESP32/ESP8266)","D8BC38":"Espressif (ESP32/ESP8266)","D8BFC0":"Espressif (ESP32/ESP8266)","D8C80C":"Tuya","D8D668":"Tuya","D8F15B":"Espressif (ESP32/ESP8266)","D8FC92":"Tuya","DC0675":"Espressif (ESP32/ESP8266)","DC0A69":"Espressif (ESP32/ESP8266)","DC1ED5":"Espressif (ESP32/ESP8266)","DC2919":"AltoBeam","DC4F22":"Espressif (ESP32/ESP8266)","DC5475":"Espressif (ESP32/ESP8266)","DC55B1":"Espressif (ESP32/ESP8266)","DCB4D9":"Espressif (ESP32/ESP8266)","DCDA0C":"Espressif (ESP32/ESP8266)","E022A1":"AltoBeam","E05A1B":"Espressif (ESP32/ESP8266)","E072A1":"Espressif (ESP32/ESP8266)","E08CFE":"Espressif (ESP32/ESP8266)","E09806":"Espressif (ESP32/ESP8266)","E0B94D":"Shenzhen Bilian","E0C7DB":"Espressif (ESP32/ESP8266)","E0D3F0":"AltoBeam","E0E2E6":"Espressif (ESP32/ESP8266)","E465B8":"Espressif (ESP32/ESP8266)","E4AEE4":"Tuya","E4B063":"Espressif (ESP32/ESP8266)","E4B323":"Espressif (ESP32/ESP8266)","E80690":"Espressif (ESP32/ESP8266)","E82D79":"AltoBeam","E831CD":"Espressif (ESP32/ESP8266)","E83DC1":"Espressif (ESP32/ESP8266)","E868E7":"Espressif (ESP32/ESP8266)","E86BEA":"Espressif (ESP32/ESP8266)","E89F6D":"Espressif (ESP32/ESP8266)","E8A7B6":"Bouffalo Lab","E8CA50":"Bouffalo Lab","E8DB84":"Espressif (ESP32/ESP8266)","E8EDBD":"Espressif (ESP32/ESP8266)","E8F494":"AltoBeam","E8F60A":"Espressif (ESP32/ESP8266)","E8FB99":"Espressif (ESP32/ESP8266)","EC3DFD":"Shenzhen Bilian","EC6260":"Espressif (ESP32/ESP8266)","EC64C9":"Espressif (ESP32/ESP8266)","EC94CB":"Espressif (ESP32/ESP8266)","ECC9FF":"Espressif (ESP32/ESP8266)","ECD61B":"Espressif (ESP32/ESP8266)","ECDA3B":"Espressif (ESP32/ESP8266)","ECE334":"Espressif (ESP32/ESP8266)","ECFABC":"Espressif (ESP32/ESP8266)","F008D1":"Espressif (ESP32/ESP8266)","F0161D":"Espressif (ESP32/ESP8266)","F024F9":"Espressif (ESP32/ESP8266)","F0276E":"AltoBeam","F09E9E":"Espressif (ESP32/ESP8266)","F0C814":"Shenzhen Bilian","F0F5BD":"Espressif (ESP32/ESP8266)","F412FA":"Espressif (ESP32/ESP8266)","F41C26":"AltoBeam","F42DC9":"Espressif (ESP32/ESP8266)","F44250":"Bouffalo Lab","F4650B":"Espressif (ESP32/ESP8266)","F4B19C":"AltoBeam","F4CFA2":"Espressif (ESP32/ESP8266)","F4E25D":"AltoBeam","F80C4E":"Espressif (ESP32/ESP8266)","F8172D":"Tuya","F843EE":"Espressif (ESP32/ESP8266)","F85B1B":"Espressif (ESP32/ESP8266)","F8B3B7":"Espressif (ESP32/ESP8266)","F8F6B7":"Shenzhen Bilian","FC012C":"Espressif (ESP32/ESP8266)","FC13F0":"Bouffalo Lab","FC23CD":"Shenzhen Bilian","FC376D":"Shenzhen Bilian","FC3CD7":"Tuya","FC671F":"Tuya","FCB467":"Espressif (ESP32/ESP8266)","FCE8C0":"Espressif (ESP32/ESP8266)","FCF5C4":"Espressif (ESP32/ESP8266)","FCFD71":"AltoBeam"}}

CAMERA_PORTS = {554: "RTSP video stream", 8554: "RTSP video stream", 8000: "Hikvision SDK", 37777: "Dahua SDK", 34567: "XMEye DVR"}
# Wi-Fi names that cheap cameras broadcast during setup (best effort; anything can be renamed).
CAM_SSID = re.compile(r"(?i)(\bipc\b|ipcam|hdwificam|wifi[_-]?cam|\bcam\b|camera|spycam|\bmv\d|\bmini\b|\bdv[_-]?\d|\bwifi_?\d{3,}|\bp2p)")

# ---------- output ----------
COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
if COLOR and os.name == "nt":
    os.system("")  # turn on ANSI colors in the Windows console


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if COLOR else str(text)


RED, YEL, GRN, DIM, BOLD, CYAN = "1;31", "1;33", "32", "2", "1", "36"


# ---------- helpers ----------
def run(cmd, timeout=15):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="ignore").stdout
    except Exception:
        return ""


def norm_mac(mac):
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper() if len(h) == 12 else ""


def maker(mac):
    p = norm_mac(mac).replace(":", "")[:6]
    if not p:
        return None, None
    if p in OUI["strong"]:
        return OUI["strong"][p], "strong"
    if p in OUI["weak"]:
        return OUI["weak"][p], "weak"
    return None, None


def private_mac(mac):
    m = norm_mac(mac)
    return bool(m) and int(m[:2], 16) & 0x02 == 0x02  # locally administered bit = randomized MAC


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet is sent; just picks the outgoing interface
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


# ---------- LAN scan ----------
def wake_hosts(net):
    """Send one tiny UDP packet to every address so the OS learns their MAC addresses (ARP)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    for ip in net.hosts():
        try:
            s.sendto(b"", (str(ip), 9))
        except OSError:
            pass
    s.close()


def arp_table():
    out = {}
    if os.name == "nt":
        text = run(["arp", "-a"])
        for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", text):
            out[ip] = norm_mac(mac)
    elif os.path.exists("/proc/net/arp"):
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                    out[parts[0]] = norm_mac(parts[3])
    else:
        text = run(["arp", "-an"])
        for ip, mac in re.findall(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)", text):
            mac = ":".join(x.zfill(2) for x in mac.split(":"))
            out[ip] = norm_mac(mac)
    return {ip: m for ip, m in out.items() if m and m not in ("FF:FF:FF:FF:FF:FF",) and not ip.endswith(".255")}


ONVIF_PROBE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
    '<e:Header><w:MessageID>uuid:{id}</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
    '<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>'
    '<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>'
)


def onvif_discover(wait=2.5):
    """Ask 'any network cameras here?' the standard way (ONVIF WS-Discovery). Most IP cameras answer."""
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.3)
    try:
        s.sendto(ONVIF_PROBE.format(id=uuid.uuid4()).encode(), ("239.255.255.250", 3702))
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(65535)
            except socket.timeout:
                continue
            text = data.decode(errors="ignore")
            if "NetworkVideoTransmitter" in text or "onvif" in text.lower():
                name = re.search(r"onvif://www\.onvif\.org/(?:name|hardware)/([^\s<]+)", text)
                found[ip] = name.group(1) if name else "ONVIF camera"
    except OSError:
        pass
    finally:
        s.close()
    return found


def port_open(ip, port, timeout=0.5):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            if port in (554, 8554):  # confirm it really speaks RTSP (video streaming)
                s.settimeout(timeout)
                s.sendall(f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
                return s.recv(64).startswith(b"RTSP/")
            return True
    except OSError:
        return False


def scan(args):
    me = local_ip()
    if args.subnet:
        net = ipaddress.ip_network(args.subnet, strict=False)
    elif me:
        net = ipaddress.ip_network(f"{me}/24", strict=False)
    else:
        sys.exit("camwho: no network found. Connect to the Wi-Fi first.")
    if not args.json:
        print(c(f"camwho {__version__}", BOLD), c(f"· scanning {net} (you are {me})", DIM))
    wake_hosts(net)
    with cf.ThreadPoolExecutor(1) as ex:
        onvif = ex.submit(onvif_discover)
        time.sleep(1.5)
        hosts = arp_table()
        onvif_hits = onvif.result()
    for ip in onvif_hits:
        hosts.setdefault(ip, "")
    hosts = {ip: m for ip, m in hosts.items() if ipaddress.ip_address(ip) in net and ip != me}

    ports = {ip: [] for ip in hosts}
    if not args.no_ports:
        jobs = {}
        with cf.ThreadPoolExecutor(64) as ex:
            for ip in hosts:
                for p in CAMERA_PORTS:
                    jobs[ex.submit(port_open, ip, p)] = (ip, p)
            for fut in cf.as_completed(jobs):
                ip, p = jobs[fut]
                if fut.result():
                    ports[ip].append(p)

    results = []
    for ip, mac in sorted(hosts.items(), key=lambda kv: tuple(int(x) for x in kv[0].split("."))):
        name, kind = maker(mac)
        score, why = 0, []
        if ip in onvif_hits:
            score += 3; why.append(f"answers as a camera ({onvif_hits[ip]})")
        for p in sorted(ports[ip]):
            score += 3 if p in (554, 8554) else 2; why.append(f"port {p} open: {CAMERA_PORTS[p]}")
        if kind == "strong":
            score += 3; why.append(f"camera maker: {name}")
        elif kind == "weak":
            score += 1; why.append(f"chip used in cheap cameras: {name}")
        if private_mac(mac):
            why.append("private (random) MAC: maker hidden")
        verdict = "likely camera" if score >= 3 else "check it" if score >= 1 else "ok"
        results.append({"ip": ip, "mac": mac, "maker": name, "score": score, "verdict": verdict, "why": why})

    if args.json:
        print(json.dumps({"network": str(net), "devices": results}, indent=2))
        return
    width = max([len(r["ip"]) for r in results] + [8])
    for r in results:
        tag = {"likely camera": c("⚠ LIKELY CAMERA", RED), "check it": c("? check it", YEL), "ok": c("ok", GRN)}[r["verdict"]]
        print(f"  {r['ip']:<{width}}  {c(r['mac'] or '??:??:??:??:??:??', DIM)}  {tag}")
        for w in r["why"]:
            print(c(f"  {'':<{width}}    └ {w}", DIM))
    n = sum(r["verdict"] == "likely camera" for r in results)
    m = sum(r["verdict"] == "check it" for r in results)
    print()
    if n:
        print(c(f"⚠ {n} likely camera{'s' if n > 1 else ''} on this network.", RED), "Run `camwho hunt` and walk around to find it.")
    elif m:
        print(c(f"? {m} device{'s' if m > 1 else ''} worth a look.", YEL), f"{len(results)} devices found.")
    else:
        print(c(f"✓ No network cameras found among {len(results)} devices.", GRN), c("Cameras without Wi-Fi can't be seen this way.", DIM))


# ---------- Wi-Fi hunt ----------
def trigger_windows_scan():
    """Ask Windows for a fresh Wi-Fi scan (otherwise results can be a minute old)."""
    try:
        import ctypes
        from ctypes import wintypes
        wlan = ctypes.windll.wlanapi

        class GUID(ctypes.Structure):
            _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]

        class INFO(ctypes.Structure):
            _fields_ = [("guid", GUID), ("desc", ctypes.c_wchar * 256), ("state", wintypes.DWORD)]

        class LIST(ctypes.Structure):
            _fields_ = [("n", wintypes.DWORD), ("i", wintypes.DWORD), ("items", INFO * 1)]

        h, ver = wintypes.HANDLE(), wintypes.DWORD()
        if wlan.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(h)):
            return
        lst = ctypes.POINTER(LIST)()
        if not wlan.WlanEnumInterfaces(h, None, ctypes.byref(lst)):
            items = ctypes.cast(ctypes.byref(lst.contents.items), ctypes.POINTER(INFO * lst.contents.n)).contents
            for it in items:
                wlan.WlanScan(h, ctypes.byref(it.guid), None, None, None)
            wlan.WlanFreeMemory(lst)
        wlan.WlanCloseHandle(h, None)
    except Exception:
        pass


def wifi_networks():
    """[(ssid, bssid, signal 0-100)] of nearby access points."""
    nets = []
    system = platform.system()
    if system == "Windows":
        trigger_windows_scan()
        text = run(["netsh", "wlan", "show", "networks", "mode=bssid"])
        ssid = ""
        for line in text.splitlines():
            m = re.match(r"\s*SSID \d+\s*:\s*(.*)", line)
            if m:
                ssid = m.group(1).strip(); continue
            m = re.match(r"\s*BSSID \d+\s*:\s*([0-9a-fA-F:]{17})", line)
            if m:
                nets.append([ssid, norm_mac(m.group(1)), 0]); continue
            m = re.match(r"\s*(?:Signal|Sinyal|Signalqualit\w*|Señal|Signal\w*)\s*:\s*(\d+)%", line)
            if m and nets:
                nets[-1][2] = int(m.group(1))
    elif system == "Linux":
        text = run(["nmcli", "-t", "-e", "yes", "-f", "SSID,BSSID,SIGNAL", "dev", "wifi", "list", "--rescan", "yes"], timeout=25)
        for line in text.splitlines():
            parts = re.split(r"(?<!\\):", line)
            if len(parts) >= 8:
                ssid = parts[0].replace("\\:", ":")
                bssid = ":".join(parts[1:7]).replace("\\", "")
                nets.append([ssid, norm_mac(bssid), int(parts[7] or 0)])
    elif system == "Darwin":
        text = run(["system_profiler", "SPAirPortDataType"], timeout=30)
        ssid = None
        for line in text.splitlines():
            m = re.match(r"\s{12}(\S.*):\s*$", line)
            if m:
                ssid = m.group(1); continue
            m = re.search(r"Signal / Noise:\s*(-?\d+) dBm", line)
            if m and ssid:
                dbm = int(m.group(1))
                nets.append([ssid, "", max(0, min(100, 2 * (dbm + 100)))])
    return [tuple(n) for n in nets]


def camera_like(ssid, bssid, target):
    if target:
        return target.lower() in (ssid or "").lower() or target.upper().replace("-", ":") == bssid
    name, kind = maker(bssid)
    return bool(CAM_SSID.search(ssid or "")) or kind is not None


def bar(sig, width=30):
    fill = int(round(sig / 100 * width))
    col = RED if sig >= 70 else YEL if sig >= 40 else CYAN
    return c("█" * fill, col) + c("░" * (width - fill), DIM)


def hunt(args):
    print(c("camwho hunt", BOLD), c("· walk slowly around the room. Ctrl+C to stop.", DIM))
    print(c("Signal goes UP as you get closer to the device.\n", DIM))
    last = {}
    try:
        while True:
            nets = wifi_networks()
            if not nets:
                print(c("No Wi-Fi data. Is Wi-Fi turned on? (macOS may need Location access for Terminal.)", YEL))
            sus = sorted([n for n in nets if camera_like(n[0], n[1], args.ssid)], key=lambda n: -n[2])
            lines = []
            for ssid, bssid, sig in sus[:6]:
                key = bssid or ssid
                prev = last.get(key)
                trend = "" if prev is None else c(" ▲ WARMER", RED) if sig > prev + 3 else c(" ▼ colder", CYAN) if sig < prev - 3 else c(" = same", DIM)
                last[key] = sig
                who = maker(bssid)[0]
                lines.append(f"  {bar(sig)} {sig:3d}%  {ssid or '(hidden)'} {c(bssid, DIM)}{c(' · ' + who, DIM) if who else ''}{trend}")
            stamp = time.strftime("%H:%M:%S")
            if COLOR:
                sys.stdout.write("\033[2J\033[H")
                print(c("camwho hunt", BOLD), c(f"· {stamp} · {len(nets)} Wi-Fi signals nearby, {len(sus)} camera-like", DIM))
                print(c("Signal goes UP as you get closer. Ctrl+C to stop.\n", DIM))
            else:
                print(f"-- {stamp}: {len(sus)} camera-like of {len(nets)}")
            print("\n".join(lines) if lines else c("  nothing camera-like yet… keep walking", DIM))
            sys.stdout.flush()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="camwho", description="Find hidden cameras around you.")
    ap.add_argument("--version", action="version", version=f"camwho {__version__}")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan the Wi-Fi you're on (default)")
    for p in (ap, s):
        p.add_argument("--subnet", help="network to scan, e.g. 192.168.1.0/24 (default: yours, /24)")
        p.add_argument("--no-ports", action="store_true", help="skip the camera-port check")
        p.add_argument("--json", action="store_true", help="machine-readable output")
    h = sub.add_parser("hunt", help="live warmer/colder meter for camera-like Wi-Fi signals")
    h.add_argument("--ssid", help="follow one network (name or BSSID) instead of auto-detecting")
    h.add_argument("--interval", type=float, default=2.0, help="seconds between readings (default 2)")
    args = ap.parse_args(argv)
    if args.cmd == "hunt":
        hunt(args)
    else:
        scan(args)


if __name__ == "__main__":
    main()
