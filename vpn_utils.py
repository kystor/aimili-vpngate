#!/usr/bin/env python3
from __future__ import annotations
import json
import os
import re
import socket
import subprocess
import time
import urllib.parse
import urllib.request
import threading
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "vpngate_data"
IP_CACHE_FILE = DATA_DIR / "ip_cache.json"

ip_cache_lock = threading.RLock()

COUNTRY_TRANSLATIONS = {
    # A
    "Afghanistan": "阿富汗",
    "Åland Islands": "奥兰群岛",
    "Aland Islands": "奥兰群岛",
    "Åland": "奥兰群岛",
    "Aland": "奥兰群岛",
    "Albania": "阿尔巴尼亚",
    "Algeria": "阿尔及利亚",
    "American Samoa": "美属萨摩亚",
    "Andorra": "安道尔",
    "Angola": "安哥拉",
    "Anguilla": "安圭拉",
    "Antarctica": "南极洲",
    "Antigua and Barbuda": "安提瓜和巴布达",
    "Antigua & Barbuda": "安提瓜和巴布达",
    "Argentina": "阿根廷",
    "Armenia": "亚美尼亚",
    "Aruba": "阿鲁巴",
    "Australia": "澳大利亚",
    "Austria": "奥地利",
    "Azerbaijan": "阿塞拜疆",

    # B
    "Bahamas": "巴哈马",
    "The Bahamas": "巴哈马",
    "Bahamas, The": "巴哈马",
    "Bahrain": "巴林",
    "Bangladesh": "孟加拉国",
    "Barbados": "巴巴多斯",
    "Belarus": "白俄罗斯",
    "Belgium": "比利时",
    "Belize": "伯利兹",
    "Benin": "贝宁",
    "Bermuda": "百慕大",
    "Bhutan": "不丹",
    "Bolivia": "玻利维亚",
    "Bolivia, Plurinational State of": "玻利维亚",
    "Bolivia Plurinational State of": "玻利维亚",
    "Bolivia (Plurinational State of)": "玻利维亚",
    "Plurinational State of Bolivia": "玻利维亚",
    "Bonaire, Sint Eustatius and Saba": "荷兰加勒比区",
    "Bonaire Sint Eustatius and Saba": "荷兰加勒比区",
    "Bonaire, St. Eustatius and Saba": "荷兰加勒比区",
    "Caribbean Netherlands": "荷兰加勒比区",
    "Bonaire": "博奈尔",
    "Sint Eustatius": "圣尤斯特歇斯",
    "Saba": "萨巴",
    "Bosnia and Herzegovina": "波黑",
    "Bosnia & Herzegovina": "波黑",
    "Bosnia and Hercegovina": "波黑",
    "Bosnia-Herzegovina": "波黑",
    "Botswana": "博茨瓦纳",
    "Bouvet Island": "布韦岛",
    "Brazil": "巴西",
    "British Indian Ocean Territory": "英属印度洋领地",
    "British Virgin Islands": "英属维尔京群岛",
    "Brunei": "文莱",
    "Brunei Darussalam": "文莱",
    "Bulgaria": "保加利亚",
    "Burkina Faso": "布基纳法索",
    "Burma": "缅甸",
    "Burundi": "布隆迪",

    # C
    "Cabo Verde": "佛得角",
    "Cape Verde": "佛得角",
    "Cambodia": "柬埔寨",
    "Cameroon": "喀麦隆",
    "Canada": "加拿大",
    "Cayman Islands": "开曼群岛",
    "The Cayman Islands": "开曼群岛",
    "Central African Republic": "中非共和国",
    "Chad": "乍得",
    "Chile": "智利",
    "China": "中国",
    "People's Republic of China": "中国",
    "China, People's Republic of": "中国",
    "China Mainland": "中国大陆",
    "Mainland China": "中国大陆",
    "Christmas Island": "圣诞岛",
    "Cocos (Keeling) Islands": "科科斯（基林）群岛",
    "Cocos Islands": "科科斯（基林）群岛",
    "Cocos Keeling Islands": "科科斯（基林）群岛",
    "Colombia": "哥伦比亚",
    "Comoros": "科摩罗",
    "Congo": "刚果（布）",
    "Republic of the Congo": "刚果（布）",
    "Republic of Congo": "刚果（布）",
    "Congo, Republic of the": "刚果（布）",
    "Congo Republic of the": "刚果（布）",
    "Congo, Republic of": "刚果（布）",
    "Congo-Brazzaville": "刚果（布）",
    "Congo (Brazzaville)": "刚果（布）",
    "Congo, The Democratic Republic of the": "刚果（金）",
    "Congo The Democratic Republic of the": "刚果（金）",
    "Congo, Democratic Republic of the": "刚果（金）",
    "Congo Democratic Republic of the": "刚果（金）",
    "Congo, Democratic Republic of": "刚果（金）",
    "Congo (the Democratic Republic of the)": "刚果（金）",
    "Democratic Republic of the Congo": "刚果（金）",
    "Democratic Republic of Congo": "刚果（金）",
    "Congo-Kinshasa": "刚果（金）",
    "Congo (Kinshasa)": "刚果（金）",
    "DR Congo": "刚果（金）",
    "DRC": "刚果（金）",
    "Zaire": "刚果（金）",
    "Cook Islands": "库克群岛",
    "Costa Rica": "哥斯达黎加",
    "Côte d'Ivoire": "科特迪瓦",
    "Côte d’Ivoire": "科特迪瓦",
    "Cote d'Ivoire": "科特迪瓦",
    "Cote d’Ivoire": "科特迪瓦",
    "Cote dIvoire": "科特迪瓦",
    "Cote d Ivoire": "科特迪瓦",
    "Ivory Coast": "科特迪瓦",
    "Croatia": "克罗地亚",
    "Croatia (Hrvatska)": "克罗地亚",
    "Cuba": "古巴",
    "Curaçao": "库拉索",
    "Curacao": "库拉索",
    "Cyprus": "塞浦路斯",
    "Czech Republic": "捷克",
    "Czechia": "捷克",

    # D
    "Denmark": "丹麦",
    "Djibouti": "吉布提",
    "Dominica": "多米尼克",
    "Dominican Republic": "多米尼加共和国",

    # E
    "Ecuador": "厄瓜多尔",
    "Egypt": "埃及",
    "El Salvador": "萨尔瓦多",
    "Equatorial Guinea": "赤道几内亚",
    "Eritrea": "厄立特里亚",
    "Estonia": "爱沙尼亚",
    "Eswatini": "斯威士兰",
    "Swaziland": "斯威士兰",
    "Ethiopia": "埃塞俄比亚",

    # F
    "Falkland Islands": "福克兰群岛",
    "Falkland Islands (Malvinas)": "福克兰群岛",
    "Falkland Islands Malvinas": "福克兰群岛",
    "Malvinas Islands": "福克兰群岛",
    "Faroe Islands": "法罗群岛",
    "Faeroe Islands": "法罗群岛",
    "Fiji": "斐济",
    "Finland": "芬兰",
    "France": "法国",
    "French Guiana": "法属圭亚那",
    "French Guiana (French)": "法属圭亚那",
    "French Polynesia": "法属波利尼西亚",
    "French Southern Territories": "法属南部领地",
    "French Southern and Antarctic Lands": "法属南部领地",

    # G
    "Gabon": "加蓬",
    "Gambia": "冈比亚",
    "The Gambia": "冈比亚",
    "Gambia, The": "冈比亚",
    "Georgia": "格鲁吉亚",
    "Germany": "德国",
    "Ghana": "加纳",
    "Gibraltar": "直布罗陀",
    "Greece": "希腊",
    "Greenland": "格陵兰",
    "Grenada": "格林纳达",
    "Guadeloupe": "瓜德罗普",
    "Guam": "关岛",
    "Guatemala": "危地马拉",
    "Guernsey": "根西",
    "Guinea": "几内亚",
    "Guinea-Bissau": "几内亚比绍",
    "Guinea Bissau": "几内亚比绍",
    "Guyana": "圭亚那",

    # H
    "Haiti": "海地",
    "Heard Island and McDonald Islands": "赫德岛和麦克唐纳群岛",
    "Heard Island and McDonald Islands (Australia)": "赫德岛和麦克唐纳群岛",
    "Heard and McDonald Islands": "赫德岛和麦克唐纳群岛",
    "Holy See": "梵蒂冈",
    "Holy See (Vatican City State)": "梵蒂冈",
    "Holy See Vatican City State": "梵蒂冈",
    "Honduras": "洪都拉斯",
    "Hong Kong": "香港",
    "Hong Kong SAR": "香港",
    "Hong Kong SAR China": "香港",
    "Hong Kong, China": "香港",
    "Hong Kong China": "香港",
    "Hong Kong Special Administrative Region of China": "香港",
    "Hungary": "匈牙利",

    # I
    "Iceland": "冰岛",
    "India": "印度",
    "Indonesia": "印度尼西亚",
    "Iran": "伊朗",
    "Iran, Islamic Republic of": "伊朗",
    "Iran Islamic Republic of": "伊朗",
    "Iran (Islamic Republic of)": "伊朗",
    "Islamic Republic of Iran": "伊朗",
    "Iraq": "伊拉克",
    "Ireland": "爱尔兰",
    "Republic of Ireland": "爱尔兰",
    "Isle of Man": "马恩岛",
    "Isle Of Man": "马恩岛",
    "Israel": "以色列",
    "Italy": "意大利",

    # J
    "Jamaica": "牙买加",
    "Japan": "日本",
    "Jersey": "泽西",
    "Jordan": "约旦",

    # K
    "Kazakhstan": "哈萨克斯坦",
    "Kenya": "肯尼亚",
    "Kiribati": "基里巴斯",
    "Korea": "韩国",
    "Korea Republic of": "韩国",
    "Korea, Republic of": "韩国",
    "Korea (Republic of)": "韩国",
    "Korea, South": "韩国",
    "Korea South": "韩国",
    "Korea (South)": "韩国",
    "Republic of Korea": "韩国",
    "South Korea": "韩国",
    "ROK": "韩国",
    "Korea, Democratic People's Republic of": "朝鲜",
    "Korea Democratic People's Republic of": "朝鲜",
    "Korea, Democratic People’s Republic of": "朝鲜",
    "Korea Democratic Peoples Republic of": "朝鲜",
    "Korea (Democratic People's Republic of)": "朝鲜",
    "Democratic People's Republic of Korea": "朝鲜",
    "Democratic People’s Republic of Korea": "朝鲜",
    "Korea, North": "朝鲜",
    "Korea North": "朝鲜",
    "Korea (North)": "朝鲜",
    "North Korea": "朝鲜",
    "DPRK": "朝鲜",
    "Kuwait": "科威特",
    "Kyrgyzstan": "吉尔吉斯斯坦",
    "Kyrgyz Republic": "吉尔吉斯斯坦",

    # L
    "Laos": "老挝",
    "Lao People's Democratic Republic": "老挝",
    "Lao People’s Democratic Republic": "老挝",
    "Lao Peoples Democratic Republic": "老挝",
    "Lao PDR": "老挝",
    "Latvia": "拉脱维亚",
    "Lebanon": "黎巴嫩",
    "Lesotho": "莱索托",
    "Liberia": "利比里亚",
    "Libya": "利比亚",
    "Libyan Arab Jamahiriya": "利比亚",
    "Liechtenstein": "列支敦士登",
    "Lithuania": "立陶宛",
    "Luxembourg": "卢森堡",

    # M
    "Macao": "澳门",
    "Macau": "澳门",
    "Macao SAR": "澳门",
    "Macau SAR": "澳门",
    "Macao SAR China": "澳门",
    "Macau SAR China": "澳门",
    "Macao, China": "澳门",
    "Macau, China": "澳门",
    "Macao China": "澳门",
    "Macao Special Administrative Region of China": "澳门",
    "Macedonia": "北马其顿",
    "North Macedonia": "北马其顿",
    "Republic of North Macedonia": "北马其顿",
    "Republic of Macedonia": "北马其顿",
    "Macedonia, The Former Yugoslav Republic of": "北马其顿",
    "Macedonia The Former Yugoslav Republic of": "北马其顿",
    "Macedonia (the former Yugoslav Republic of)": "北马其顿",
    "The Former Yugoslav Republic of Macedonia": "北马其顿",
    "Macedonia (FYROM)": "北马其顿",
    "FYROM": "北马其顿",
    "Madagascar": "马达加斯加",
    "Malawi": "马拉维",
    "Malaysia": "马来西亚",
    "Maldives": "马尔代夫",
    "Mali": "马里",
    "Malta": "马耳他",
    "Marshall Islands": "马绍尔群岛",
    "Martinique": "马提尼克",
    "Mauritania": "毛里塔尼亚",
    "Mauritius": "毛里求斯",
    "Mayotte": "马约特",
    "Mexico": "墨西哥",
    "Micronesia": "密克罗尼西亚",
    "Micronesia, Federated States of": "密克罗尼西亚",
    "Micronesia Federated States of": "密克罗尼西亚",
    "Micronesia (Federated States of)": "密克罗尼西亚",
    "Federated States of Micronesia": "密克罗尼西亚",
    "Moldova": "摩尔多瓦",
    "Moldova, Republic of": "摩尔多瓦",
    "Moldova Republic of": "摩尔多瓦",
    "Moldova (Republic of)": "摩尔多瓦",
    "Republic of Moldova": "摩尔多瓦",
    "Monaco": "摩纳哥",
    "Mongolia": "蒙古",
    "Montenegro": "黑山",
    "Montserrat": "蒙特塞拉特",
    "Morocco": "摩洛哥",
    "Mozambique": "莫桑比克",
    "Myanmar": "缅甸",
    "Myanmar (Burma)": "缅甸",

    # N
    "Namibia": "纳米比亚",
    "Nauru": "瑙鲁",
    "Nepal": "尼泊尔",
    "Netherlands": "荷兰",
    "The Netherlands": "荷兰",
    "Netherlands (Kingdom of the)": "荷兰",
    "Kingdom of the Netherlands": "荷兰",
    "Holland": "荷兰",
    "New Caledonia": "新喀里多尼亚",
    "New Zealand": "新西兰",
    "Nicaragua": "尼加拉瓜",
    "Niger": "尼日尔",
    "Nigeria": "尼日利亚",
    "Niue": "纽埃",
    "Norfolk Island": "诺福克岛",
    "Northern Mariana Islands": "北马里亚纳群岛",
    "Northern Marianas": "北马里亚纳群岛",
    "Norway": "挪威",

    # O
    "Oman": "阿曼",

    # P
    "Pakistan": "巴基斯坦",
    "Palau": "帕劳",
    "Palestine": "巴勒斯坦",
    "Palestine, State of": "巴勒斯坦",
    "Palestine State of": "巴勒斯坦",
    "State of Palestine": "巴勒斯坦",
    "Palestinian Territory": "巴勒斯坦",
    "Palestinian Territories": "巴勒斯坦",
    "Palestinian Territory, Occupied": "巴勒斯坦",
    "Palestinian Territory Occupied": "巴勒斯坦",
    "Occupied Palestinian Territory": "巴勒斯坦",
    "Panama": "巴拿马",
    "Papua New Guinea": "巴布亚新几内亚",
    "Paraguay": "巴拉圭",
    "Peru": "秘鲁",
    "Philippines": "菲律宾",
    "The Philippines": "菲律宾",
    "Pitcairn": "皮特凯恩群岛",
    "Pitcairn Islands": "皮特凯恩群岛",
    "Pitcairn Island": "皮特凯恩群岛",
    "Poland": "波兰",
    "Portugal": "葡萄牙",
    "Puerto Rico": "波多黎各",

    # Q
    "Qatar": "卡塔尔",

    # R
    "Réunion": "留尼汪",
    "Reunion": "留尼汪",
    "Reunion Island": "留尼汪",
    "Romania": "罗马尼亚",
    "Russia": "俄罗斯",
    "Russian": "俄罗斯",
    "Russian Federation": "俄罗斯",
    "Rwanda": "卢旺达",

    # S
    "Saint Barthélemy": "圣巴泰勒米",
    "Saint Barthelemy": "圣巴泰勒米",
    "St. Barthélemy": "圣巴泰勒米",
    "St. Barthelemy": "圣巴泰勒米",
    "Saint Helena": "圣赫勒拿",
    "St. Helena": "圣赫勒拿",
    "Saint Helena, Ascension and Tristan da Cunha": "圣赫勒拿、阿森松和特里斯坦-达库尼亚",
    "Saint Helena Ascension and Tristan da Cunha": "圣赫勒拿、阿森松和特里斯坦-达库尼亚",
    "Saint Kitts and Nevis": "圣基茨和尼维斯",
    "Saint Kitts & Nevis": "圣基茨和尼维斯",
    "St. Kitts and Nevis": "圣基茨和尼维斯",
    "Saint Lucia": "圣卢西亚",
    "St. Lucia": "圣卢西亚",
    "Saint Martin": "法属圣马丁",
    "Saint Martin (French part)": "法属圣马丁",
    "Saint Martin French part": "法属圣马丁",
    "French Saint Martin": "法属圣马丁",
    "St. Martin": "法属圣马丁",
    "Saint Pierre and Miquelon": "圣皮埃尔和密克隆",
    "Saint Pierre & Miquelon": "圣皮埃尔和密克隆",
    "St. Pierre and Miquelon": "圣皮埃尔和密克隆",
    "Saint Vincent and the Grenadines": "圣文森特和格林纳丁斯",
    "Saint Vincent and Grenadines": "圣文森特和格林纳丁斯",
    "Saint Vincent & the Grenadines": "圣文森特和格林纳丁斯",
    "St. Vincent and the Grenadines": "圣文森特和格林纳丁斯",
    "Samoa": "萨摩亚",
    "Western Samoa": "萨摩亚",
    "San Marino": "圣马力诺",
    "Sao Tome and Principe": "圣多美和普林西比",
    "São Tomé and Príncipe": "圣多美和普林西比",
    "São Tomé & Príncipe": "圣多美和普林西比",
    "Sao Tome & Principe": "圣多美和普林西比",
    "Saudi Arabia": "沙特阿拉伯",
    "Senegal": "塞内加尔",
    "Serbia": "塞尔维亚",
    "Republic of Serbia": "塞尔维亚",
    "Seychelles": "塞舌尔",
    "Sierra Leone": "塞拉利昂",
    "Singapore": "新加坡",
    "Sint Maarten": "荷属圣马丁",
    "Sint Maarten (Dutch part)": "荷属圣马丁",
    "Sint Maarten Dutch part": "荷属圣马丁",
    "Saint Martin (Dutch part)": "荷属圣马丁",
    "Dutch Sint Maarten": "荷属圣马丁",
    "Slovakia": "斯洛伐克",
    "Slovak Republic": "斯洛伐克",
    "Slovenia": "斯洛文尼亚",
    "Solomon Islands": "所罗门群岛",
    "Somalia": "索马里",
    "South Africa": "南非",
    "South Georgia and the South Sandwich Islands": "南乔治亚和南桑威奇群岛",
    "South Georgia and South Sandwich Islands": "南乔治亚和南桑威奇群岛",
    "South Georgia & South Sandwich Islands": "南乔治亚和南桑威奇群岛",
    "South Sudan": "南苏丹",
    "Spain": "西班牙",
    "Sri Lanka": "斯里兰卡",
    "Sudan": "苏丹",
    "Suriname": "苏里南",
    "Svalbard and Jan Mayen": "斯瓦尔巴和扬马延",
    "Svalbard and Jan Mayen Islands": "斯瓦尔巴和扬马延",
    "Svalbard & Jan Mayen": "斯瓦尔巴和扬马延",
    "Svalbard": "斯瓦尔巴群岛",
    "Jan Mayen": "扬马延岛",
    "Sweden": "瑞典",
    "Switzerland": "瑞士",
    "Syria": "叙利亚",
    "Syrian Arab Republic": "叙利亚",

    # T
    "Taiwan": "台湾",
    "Taiwan Province of China": "台湾",
    "Taiwan, Province of China": "台湾",
    "Taiwan (Province of China)": "台湾",
    "Taiwan, China": "台湾",
    "Taiwan China": "台湾",
    "Tajikistan": "塔吉克斯坦",
    "Tanzania": "坦桑尼亚",
    "Tanzania, United Republic of": "坦桑尼亚",
    "Tanzania United Republic of": "坦桑尼亚",
    "Tanzania (United Republic of)": "坦桑尼亚",
    "United Republic of Tanzania": "坦桑尼亚",
    "Thailand": "泰国",
    "Timor-Leste": "东帝汶",
    "Timor Leste": "东帝汶",
    "East Timor": "东帝汶",
    "Togo": "多哥",
    "Tokelau": "托克劳",
    "Tonga": "汤加",
    "Trinidad and Tobago": "特立尼达和多巴哥",
    "Trinidad & Tobago": "特立尼达和多巴哥",
    "Tunisia": "突尼斯",
    "Turkey": "土耳其",
    "Türkiye": "土耳其",
    "Turkiye": "土耳其",
    "Republic of Türkiye": "土耳其",
    "Republic of Turkey": "土耳其",
    "Turkmenistan": "土库曼斯坦",
    "Turks and Caicos Islands": "特克斯和凯科斯群岛",
    "Turks & Caicos Islands": "特克斯和凯科斯群岛",
    "Tuvalu": "图瓦卢",

    # U
    "Uganda": "乌干达",
    "Ukraine": "乌克兰",
    "United Arab Emirates": "阿联酋",
    "UAE": "阿联酋",
    "U.A.E.": "阿联酋",
    "United Kingdom": "英国",
    "United Kingdom of Great Britain and Northern Ireland": "英国",
    "Great Britain": "英国",
    "Britain": "英国",
    "UK": "英国",
    "U.K.": "英国",
    "United States": "美国",
    "United States of America": "美国",
    "USA": "美国",
    "U.S.A.": "美国",
    "U.S.": "美国",
    "United States Minor Outlying Islands": "美国本土外小岛屿",
    "US Minor Outlying Islands": "美国本土外小岛屿",
    "U.S. Minor Outlying Islands": "美国本土外小岛屿",
    "United States Virgin Islands": "美属维尔京群岛",
    "US Virgin Islands": "美属维尔京群岛",
    "U.S. Virgin Islands": "美属维尔京群岛",
    "Uruguay": "乌拉圭",
    "Uzbekistan": "乌兹别克斯坦",

    # V
    "Vanuatu": "瓦努阿图",
    "Vatican": "梵蒂冈",
    "Vatican City": "梵蒂冈",
    "Vatican City State": "梵蒂冈",
    "Vatican City State (Holy See)": "梵蒂冈",
    "Venezuela": "委内瑞拉",
    "Venezuela, Bolivarian Republic of": "委内瑞拉",
    "Venezuela Bolivarian Republic of": "委内瑞拉",
    "Venezuela (Bolivarian Republic of)": "委内瑞拉",
    "Bolivarian Republic of Venezuela": "委内瑞拉",
    "Viet Nam": "越南",
    "Vietnam": "越南",
    "Virgin Islands, British": "英属维尔京群岛",
    "Virgin Islands British": "英属维尔京群岛",
    "Virgin Islands (British)": "英属维尔京群岛",
    "Virgin Islands, U.S.": "美属维尔京群岛",
    "Virgin Islands U.S.": "美属维尔京群岛",
    "Virgin Islands, US": "美属维尔京群岛",
    "Virgin Islands US": "美属维尔京群岛",
    "Virgin Islands (U.S.)": "美属维尔京群岛",
    "Virgin Islands (US)": "美属维尔京群岛",

    # W
    "Wallis and Futuna": "瓦利斯和富图纳",
    "Wallis and Futuna Islands": "瓦利斯和富图纳",
    "Wallis & Futuna": "瓦利斯和富图纳",
    "Western Sahara": "西撒哈拉",

    # Y
    "Yemen": "也门",

    # Z
    "Zambia": "赞比亚",
    "Zimbabwe": "津巴布韦",

    # GeoIP 常见非标准名称及历史名称
    "Kosovo": "科索沃",
    "Republic of Kosovo": "科索沃",
    "Netherlands Antilles": "荷属安的列斯",
    "Serbia and Montenegro": "塞尔维亚和黑山",
    "Yugoslavia": "南斯拉夫",
    "East Africa": "东非",
    "Europe": "欧洲",
    "European Union": "欧盟",
    "Asia": "亚洲",
    "Asia/Pacific Region": "亚太地区",
    "Asia Pacific Region": "亚太地区",
    "Anonymous Proxy": "匿名代理",
    "Satellite Provider": "卫星网络提供商",
    "Other Country": "其他国家或地区",
    "Unknown": "未知",
    "Unknown Country": "未知国家或地区",
}


# ISO 3166-1 alpha-2：全部 249 个正式分配的国家和地区代码
COUNTRY_CODE_TRANSLATIONS = {
    "AD": "安道尔",
    "AE": "阿联酋",
    "AF": "阿富汗",
    "AG": "安提瓜和巴布达",
    "AI": "安圭拉",
    "AL": "阿尔巴尼亚",
    "AM": "亚美尼亚",
    "AO": "安哥拉",
    "AQ": "南极洲",
    "AR": "阿根廷",
    "AS": "美属萨摩亚",
    "AT": "奥地利",
    "AU": "澳大利亚",
    "AW": "阿鲁巴",
    "AX": "奥兰群岛",
    "AZ": "阿塞拜疆",
    "BA": "波黑",
    "BB": "巴巴多斯",
    "BD": "孟加拉国",
    "BE": "比利时",
    "BF": "布基纳法索",
    "BG": "保加利亚",
    "BH": "巴林",
    "BI": "布隆迪",
    "BJ": "贝宁",
    "BL": "圣巴泰勒米",
    "BM": "百慕大",
    "BN": "文莱",
    "BO": "玻利维亚",
    "BQ": "荷兰加勒比区",
    "BR": "巴西",
    "BS": "巴哈马",
    "BT": "不丹",
    "BV": "布韦岛",
    "BW": "博茨瓦纳",
    "BY": "白俄罗斯",
    "BZ": "伯利兹",
    "CA": "加拿大",
    "CC": "科科斯（基林）群岛",
    "CD": "刚果（金）",
    "CF": "中非共和国",
    "CG": "刚果（布）",
    "CH": "瑞士",
    "CI": "科特迪瓦",
    "CK": "库克群岛",
    "CL": "智利",
    "CM": "喀麦隆",
    "CN": "中国",
    "CO": "哥伦比亚",
    "CR": "哥斯达黎加",
    "CU": "古巴",
    "CV": "佛得角",
    "CW": "库拉索",
    "CX": "圣诞岛",
    "CY": "塞浦路斯",
    "CZ": "捷克",
    "DE": "德国",
    "DJ": "吉布提",
    "DK": "丹麦",
    "DM": "多米尼克",
    "DO": "多米尼加共和国",
    "DZ": "阿尔及利亚",
    "EC": "厄瓜多尔",
    "EE": "爱沙尼亚",
    "EG": "埃及",
    "EH": "西撒哈拉",
    "ER": "厄立特里亚",
    "ES": "西班牙",
    "ET": "埃塞俄比亚",
    "FI": "芬兰",
    "FJ": "斐济",
    "FK": "福克兰群岛",
    "FM": "密克罗尼西亚",
    "FO": "法罗群岛",
    "FR": "法国",
    "GA": "加蓬",
    "GB": "英国",
    "GD": "格林纳达",
    "GE": "格鲁吉亚",
    "GF": "法属圭亚那",
    "GG": "根西",
    "GH": "加纳",
    "GI": "直布罗陀",
    "GL": "格陵兰",
    "GM": "冈比亚",
    "GN": "几内亚",
    "GP": "瓜德罗普",
    "GQ": "赤道几内亚",
    "GR": "希腊",
    "GS": "南乔治亚和南桑威奇群岛",
    "GT": "危地马拉",
    "GU": "关岛",
    "GW": "几内亚比绍",
    "GY": "圭亚那",
    "HK": "香港",
    "HM": "赫德岛和麦克唐纳群岛",
    "HN": "洪都拉斯",
    "HR": "克罗地亚",
    "HT": "海地",
    "HU": "匈牙利",
    "ID": "印度尼西亚",
    "IE": "爱尔兰",
    "IL": "以色列",
    "IM": "马恩岛",
    "IN": "印度",
    "IO": "英属印度洋领地",
    "IQ": "伊拉克",
    "IR": "伊朗",
    "IS": "冰岛",
    "IT": "意大利",
    "JE": "泽西",
    "JM": "牙买加",
    "JO": "约旦",
    "JP": "日本",
    "KE": "肯尼亚",
    "KG": "吉尔吉斯斯坦",
    "KH": "柬埔寨",
    "KI": "基里巴斯",
    "KM": "科摩罗",
    "KN": "圣基茨和尼维斯",
    "KP": "朝鲜",
    "KR": "韩国",
    "KW": "科威特",
    "KY": "开曼群岛",
    "KZ": "哈萨克斯坦",
    "LA": "老挝",
    "LB": "黎巴嫩",
    "LC": "圣卢西亚",
    "LI": "列支敦士登",
    "LK": "斯里兰卡",
    "LR": "利比里亚",
    "LS": "莱索托",
    "LT": "立陶宛",
    "LU": "卢森堡",
    "LV": "拉脱维亚",
    "LY": "利比亚",
    "MA": "摩洛哥",
    "MC": "摩纳哥",
    "MD": "摩尔多瓦",
    "ME": "黑山",
    "MF": "法属圣马丁",
    "MG": "马达加斯加",
    "MH": "马绍尔群岛",
    "MK": "北马其顿",
    "ML": "马里",
    "MM": "缅甸",
    "MN": "蒙古",
    "MO": "澳门",
    "MP": "北马里亚纳群岛",
    "MQ": "马提尼克",
    "MR": "毛里塔尼亚",
    "MS": "蒙特塞拉特",
    "MT": "马耳他",
    "MU": "毛里求斯",
    "MV": "马尔代夫",
    "MW": "马拉维",
    "MX": "墨西哥",
    "MY": "马来西亚",
    "MZ": "莫桑比克",
    "NA": "纳米比亚",
    "NC": "新喀里多尼亚",
    "NE": "尼日尔",
    "NF": "诺福克岛",
    "NG": "尼日利亚",
    "NI": "尼加拉瓜",
    "NL": "荷兰",
    "NO": "挪威",
    "NP": "尼泊尔",
    "NR": "瑙鲁",
    "NU": "纽埃",
    "NZ": "新西兰",
    "OM": "阿曼",
    "PA": "巴拿马",
    "PE": "秘鲁",
    "PF": "法属波利尼西亚",
    "PG": "巴布亚新几内亚",
    "PH": "菲律宾",
    "PK": "巴基斯坦",
    "PL": "波兰",
    "PM": "圣皮埃尔和密克隆",
    "PN": "皮特凯恩群岛",
    "PR": "波多黎各",
    "PS": "巴勒斯坦",
    "PT": "葡萄牙",
    "PW": "帕劳",
    "PY": "巴拉圭",
    "QA": "卡塔尔",
    "RE": "留尼汪",
    "RO": "罗马尼亚",
    "RS": "塞尔维亚",
    "RU": "俄罗斯",
    "RW": "卢旺达",
    "SA": "沙特阿拉伯",
    "SB": "所罗门群岛",
    "SC": "塞舌尔",
    "SD": "苏丹",
    "SE": "瑞典",
    "SG": "新加坡",
    "SH": "圣赫勒拿、阿森松和特里斯坦-达库尼亚",
    "SI": "斯洛文尼亚",
    "SJ": "斯瓦尔巴和扬马延",
    "SK": "斯洛伐克",
    "SL": "塞拉利昂",
    "SM": "圣马力诺",
    "SN": "塞内加尔",
    "SO": "索马里",
    "SR": "苏里南",
    "SS": "南苏丹",
    "ST": "圣多美和普林西比",
    "SV": "萨尔瓦多",
    "SX": "荷属圣马丁",
    "SY": "叙利亚",
    "SZ": "斯威士兰",
    "TC": "特克斯和凯科斯群岛",
    "TD": "乍得",
    "TF": "法属南部领地",
    "TG": "多哥",
    "TH": "泰国",
    "TJ": "塔吉克斯坦",
    "TK": "托克劳",
    "TL": "东帝汶",
    "TM": "土库曼斯坦",
    "TN": "突尼斯",
    "TO": "汤加",
    "TR": "土耳其",
    "TT": "特立尼达和多巴哥",
    "TV": "图瓦卢",
    "TW": "台湾",
    "TZ": "坦桑尼亚",
    "UA": "乌克兰",
    "UG": "乌干达",
    "UM": "美国本土外小岛屿",
    "US": "美国",
    "UY": "乌拉圭",
    "UZ": "乌兹别克斯坦",
    "VA": "梵蒂冈",
    "VC": "圣文森特和格林纳丁斯",
    "VE": "委内瑞拉",
    "VG": "英属维尔京群岛",
    "VI": "美属维尔京群岛",
    "VN": "越南",
    "VU": "瓦努阿图",
    "WF": "瓦利斯和富图纳",
    "WS": "萨摩亚",
    "YE": "也门",
    "YT": "马约特",
    "ZA": "南非",
    "ZM": "赞比亚",
    "ZW": "津巴布韦",
}


# 模块加载时一次性建立大小写不敏感索引，避免逐个节点遍历字典。
_COUNTRY_TRANSLATIONS_CASEFOLD = {
    name.casefold(): translation
    for name, translation in COUNTRY_TRANSLATIONS.items()
}


def translate_country(country_long: str, country_short: str = "") -> str:
    """将 VPNGate 国家或地区名称转换为中文，未匹配时保留原名。"""
    country_long = country_long or ""

    # 1. 英文原名精确匹配
    translated = COUNTRY_TRANSLATIONS.get(country_long)
    if translated is not None:
        return translated

    # 2. 去除首尾空白后精确匹配
    name = country_long.strip()
    translated = COUNTRY_TRANSLATIONS.get(name)
    if translated is not None:
        return translated

    # 3. 忽略大小写匹配
    translated = _COUNTRY_TRANSLATIONS_CASEFOLD.get(name.casefold())
    if translated is not None:
        return translated

    # 4. ISO 3166-1 alpha-2 代码兜底
    code = (country_short or "").strip().upper()
    translated = COUNTRY_CODE_TRANSLATIONS.get(code)
    if translated is not None:
        return translated

    # 5. 全部未匹配时返回去除首尾空白的原名，空值返回空字符串
    return name

def get_upstream_proxy() -> tuple[str | None, str | None, int | None]:
    """
    Returns (proxy_type, host, port) from environment variables.
    proxy_type is 'socks' or 'http'.
    """
    socks_env = os.environ.get("OPENVPN_UPSTREAM_SOCKS")
    if socks_env:
        if "://" in socks_env:
            parsed = urllib.parse.urlsplit(socks_env)
            if parsed.hostname and parsed.port:
                return "socks", parsed.hostname, parsed.port
        else:
            parts = socks_env.split(":")
            if len(parts) == 2:
                return "socks", parts[0], int(parts[1])
            elif len(parts) == 1:
                return "socks", parts[0], 10808

    http_env = os.environ.get("OPENVPN_UPSTREAM_HTTP")
    if http_env:
        if "://" in http_env:
            parsed = urllib.parse.urlsplit(http_env)
            if parsed.hostname and parsed.port:
                return "http", parsed.hostname, parsed.port
        else:
            parts = http_env.split(":")
            if len(parts) == 2:
                return "http", parts[0], int(parts[1])
            elif len(parts) == 1:
                return "http", parts[0], 10808

    for env_name in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"]:
        val = os.environ.get(env_name)
        if not val:
            continue
        if "://" in val:
            parsed = urllib.parse.urlsplit(val)
            ptype = "socks" if parsed.scheme.startswith("socks") else "http"
            if parsed.hostname and parsed.port:
                return ptype, parsed.hostname, parsed.port
        else:
            parts = val.split(":")
            if len(parts) == 2:
                return "http", parts[0], int(parts[1])
    return None, None, None

def is_config_tcp(config_text: str) -> bool:
    try:
        for line in config_text.splitlines():
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            parts = line.split()
            if parts[0].lower() == "proto" and len(parts) >= 2:
                if "tcp" in parts[1].lower():
                    return True
            elif parts[0].lower() == "remote" and len(parts) >= 4:
                if "tcp" in parts[3].lower():
                    return True
    except Exception:
        pass
    return False

def parse_remote(config_text: str, fallback_ip: str = "") -> tuple[str, int, str]:
    remote_host = fallback_ip
    remote_port = 0
    proto = "unknown"
    for raw_line in config_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        parts = line.split()
        if parts[0].lower() == "proto" and len(parts) >= 2:
            proto = parts[1].lower()
        elif parts[0].lower() == "remote" and len(parts) >= 3:
            remote_host = parts[1]
            remote_port = int(parts[2]) if parts[2].isdigit() else 0
    return remote_host, remote_port, proto

def get_physical_interface() -> str | None:
    try:
        res = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            routes = []
            for line in res.stdout.splitlines():
                if line.startswith("default via"):
                    parts = line.split()
                    try:
                        gw = parts[2]
                        dev = parts[parts.index("dev") + 1]
                        metric = 0
                        if "metric" in parts:
                            metric = int(parts[parts.index("metric") + 1])
                        routes.append((gw, dev, metric))
                    except (ValueError, IndexError):
                        continue
            if routes:
                routes.sort(key=lambda x: x[2])
                for gw, dev, metric in routes:
                    if not dev.startswith(("tun", "tap", "wg", "ppp")):
                        return dev
                return routes[0][1]
    except Exception:
        pass
    return None

def tcp_latency_ms(host: str, port: int, dev: str | None = None) -> int:
    started = time.time()
    # Auto-detect address family based on host address
    af = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(af, socket.SOCK_STREAM)
    try:
        s.settimeout(5)
        if dev:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode("utf-8"))
            except OSError:
                pass
        s.connect((host, port))
        return max(1, int((time.time() - started) * 1000))
    except OSError:
        return 0
    finally:
        try:
            s.close()
        except Exception:
            pass

def ping_latency_ms(host: str, port: int, fallback_ping: int = 0) -> int:
    dev = get_physical_interface()
    # 1. Try ping with interface binding
    if dev:
        try:
            cmd = ["ping", "-c", "1", "-W", "2", "-I", dev, host]
            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=2
            )
            if res.returncode == 0:
                match = re.search(r"time=([\d.]+)\s*ms", res.stdout)
                if match:
                    val = int(float(match.group(1)))
                    if val > 0:
                        return val
        except Exception:
            pass

    # 2. Try ping without interface binding
    try:
        cmd = ["ping", "-c", "1", "-W", "2", host]
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=2
        )
        if res.returncode == 0:
            match = re.search(r"time=([\d.]+)\s*ms", res.stdout)
            if match:
                val = int(float(match.group(1)))
                if val > 0:
                    return val
    except Exception:
        pass

    # 3. Try TCP latency check
    tcp_val = tcp_latency_ms(host, port, dev)
    if tcp_val > 0:
        return tcp_val

    # 4. Fallback
    if fallback_ping > 0:
        return fallback_ping
    return 0

def _dns_query_ok(server: str, af: int, timeout: float = 2.0) -> bool:
    """发一个真实 DNS 查询并校验响应，而不是只看 UDP connect 是否成功。"""
    import os as _os
    tx_id = _os.urandom(2)
    packet = tx_id + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" \
        + b"\x03www\x07vpngate\x03net\x00\x00\x01\x00\x01"
    sock = socket.socket(af, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        resp, _ = sock.recvfrom(2048)
        return len(resp) >= 12 and resp[:2] == tx_id and (resp[3] & 0x0F) == 0
    except Exception:
        return False
    finally:
        sock.close()

def check_and_fix_dns() -> None:
    """
    DNS 诊断。默认只诊断不修改整机 /etc/resolv.conf；
    只有显式设置 AIMILI_ALLOW_DNS_FIX=1 且真实 DNS 查询验证通过时，
    才追加带标记的公共 DNS，卸载时按标记清理。
    """
    import os as _os
    try:
        socket.getaddrinfo("www.vpngate.net", 443)
        return
    except (socket.gaierror, OSError):
        pass

    if _os.environ.get("AIMILI_ALLOW_DNS_FIX", "0").strip() != "1":
        print("[dns_heal] 域名解析失败；默认不修改 /etc/resolv.conf"
              "（如需自动修复请设置 AIMILI_ALLOW_DNS_FIX=1）", flush=True)
        return

    network_ok = any(
        _dns_query_ok(ip, af)
        for ip, af in [("8.8.8.8", socket.AF_INET), ("1.1.1.1", socket.AF_INET),
                       ("2001:4860:4860::8888", socket.AF_INET6),
                       ("2606:4700:4700::1111", socket.AF_INET6)]
    )
    if not network_ok:
        print("[dns_heal] 公共 DNS 真实查询也失败，不修改 /etc/resolv.conf", flush=True)
        return

    resolv_file = Path("/etc/resolv.conf")
    if resolv_file.exists():
        try:
            content = resolv_file.read_text(encoding="utf-8", errors="replace")
            if "aimilivpn-dns-fallback" not in content:
                print("[dns_heal] 追加带标记的公共 DNS 到 /etc/resolv.conf...", flush=True)
                with open("/etc/resolv.conf", "a", encoding="utf-8") as f:
                    f.write("\n# aimilivpn-dns-fallback\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n")
        except Exception as e:
            print(f"[dns_heal] Failed to write DNS fallback: {e}", flush=True)

def load_ip_cache() -> dict[str, dict[str, Any]]:
    with ip_cache_lock:
        try:
            if IP_CACHE_FILE.exists():
                return json.loads(IP_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
        return {}

def save_ip_cache(cache: dict[str, dict[str, Any]]) -> None:
    with ip_cache_lock:
        try:
            DATA_DIR.mkdir(exist_ok=True)
            IP_CACHE_FILE.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass

def normalize_ip_type(ip_type: Any, quality: Any = "", usage_type: Any = "", as_type: Any = "", company_type: Any = "") -> str:
    text = " ".join(str(part or "").strip().lower() for part in [ip_type, quality, usage_type, as_type, company_type])
    hosting_words = ("hosting", "datacenter", "data center", "idc", "机房", "数据中心", "云服务", "服务器", "托管")
    if any(word in text for word in hosting_words):
        return "hosting"
    # IP类型只区分住宅和机房，代理/移动等特征继续放在网络质量中展示。
    return "residential"

def fetch_iping_ip_type(ip: str) -> str:
    url = "https://api.iping.cc/v1/query?" + urllib.parse.urlencode({"ip": ip, "language": "zh"})
    request = urllib.request.Request(url, headers={"User-Agent": "vpngate-manager/2.2"})
    with urllib.request.urlopen(request, timeout=8) as response:
        payload = json.loads(response.read().decode("utf-8", errors="replace"))
    data = payload.get("data") if payload.get("code") == 200 else None
    if not isinstance(data, dict):
        return ""
    return normalize_ip_type(
        data.get("type"),
        "",
        data.get("usage_type"),
        data.get("as_type"),
        data.get("company_type"),
    )

def enrich_ip_info(nodes: list[dict[str, Any]]) -> None:
    # 1. Read cache thread-safely
    with ip_cache_lock:
        cache = load_ip_cache()

    ips_to_query = []
    now = time.time()

    for node in nodes:
        ip = node.get("ip") or node.get("remote_host")
        if not ip:
            continue
        if ip in cache and now - cache[ip].get("cached_at", 0) < 7 * 24 * 3600:
            cached = cache[ip]
            node["owner"] = cached.get("owner", "")
            node["asn"] = cached.get("asn", "")
            node["as_name"] = cached.get("as_name", "")
            node["location"] = cached.get("location", "")
            node["ip_type"] = normalize_ip_type(cached.get("ip_type"), cached.get("quality"))
            node["quality"] = cached.get("quality", "")
        else:
            if ip not in ips_to_query:
                ips_to_query.append(ip)

    if not ips_to_query:
        return

    # 2. Perform HTTP query outside lock
    new_entries = {}
    chunk_size = 100
    iping_available = True
    for i in range(0, len(ips_to_query), chunk_size):
        chunk = ips_to_query[i : i + chunk_size]
        payload = json.dumps(chunk).encode("utf-8")
        request = urllib.request.Request(
            "http://ip-api.com/batch?lang=zh-CN&fields=status,message,query,country,regionName,city,isp,org,as,asname,proxy,hosting,mobile",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "vpngate-manager/2.2"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                data = json.loads(response.read().decode("utf-8", errors="replace"))
                for item in data:
                    if item.get("status") != "success":
                        continue
                    query_ip = item.get("query")
                    if not query_ip:
                        continue

                    quality = "normal"
                    if item.get("proxy"):
                        quality = "proxy"
                    elif item.get("hosting"):
                        quality = "datacenter"
                    elif item.get("mobile"):
                        quality = "mobile"

                    ip_type = normalize_ip_type("hosting" if item.get("hosting") else "residential", quality)
                    if iping_available:
                        try:
                            ip_type = fetch_iping_ip_type(query_ip) or ip_type
                        except Exception as e:
                            iping_available = False
                            print(f"[enrich_ip_info] IPing 类型查询失败，已回退到 ip-api: {e}", flush=True)

                    loc = " ".join(part for part in [item.get("country"), item.get("regionName"), item.get("city")] if part)

                    new_entries[query_ip] = {
                        "owner": item.get("org") or item.get("isp") or "",
                        "asn": item.get("as") or "",
                        "as_name": item.get("asname") or "",
                        "location": loc,
                        "ip_type": ip_type,
                        "quality": quality,
                        "cached_at": now,
                    }
        except Exception as e:
            print(f"[enrich_ip_info] Query failed: {e}", flush=True)

    if not new_entries:
        return

    # 3. Save cache thread-safely (reload & update to avoid overwrite of concurrent queries)
    with ip_cache_lock:
        cache = load_ip_cache()
        cache.update(new_entries)
        save_ip_cache(cache)

    # 4. Enrich nodes with newly queried info
    for node in nodes:
        ip = node.get("ip") or node.get("remote_host")
        if ip in new_entries:
            cached = new_entries[ip]
            node["owner"] = cached.get("owner", "")
            node["asn"] = cached.get("asn", "")
            node["as_name"] = cached.get("as_name", "")
            node["location"] = cached.get("location", "")
            node["ip_type"] = normalize_ip_type(cached.get("ip_type"), cached.get("quality"))
            node["quality"] = cached.get("quality", "")


def diagnose_api_failure(api_url: str = "https://www.vpngate.net/api/iphone/") -> tuple[int, str]:
    try:
        parsed = urllib.parse.urlsplit(api_url)
        domain = parsed.hostname or "www.vpngate.net"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except Exception:
        domain = "www.vpngate.net"
        port = 443

    # 1. 检查本地 DNS 解析是否完全失效
    dns_ok = False
    for test_domain in ["api.ipify.org", "dns.google", "one.one.one.one"]:
        try:
            socket.getaddrinfo(test_domain, 443)
            dns_ok = True
            break
        except Exception:
            pass

    # 2. 检查是否能解析 API 域名
    api_dns_ok = False
    api_addr = None  # (af, ip) tuple
    try:
        results = socket.getaddrinfo(domain, port, 0, socket.SOCK_STREAM)
        if results:
            api_dns_ok = True
            api_addr = (results[0][0], results[0][4][0])  # (address_family, ip)
    except Exception:
        pass

    if not api_dns_ok:
        if not dns_ok:
            return 1006, "[ERR_LOCAL_DNS_BROKEN] 本地 DNS 解析器完全失效。原因: 无法解析任何外部域名，请检查系统 DNS 配置(如 /etc/resolv.conf)及外网连接。"
        else:
            return 1007, f"[ERR_API_DOMAIN_BLOCKED] 解析 API 域名 {domain} 失败。原因: 其他外部域名解析正常，确认该官方 API 域名遭 DNS 污染或本地防火墙拦截。"

    # 3. 检查 TCP 连接 API 域名
    api_conn_ok = False
    api_af, api_ip = api_addr
    s = socket.socket(api_af, socket.SOCK_STREAM)
    s.settimeout(4)
    try:
        s.connect((api_ip, port))
        api_conn_ok = True
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass

    if not api_conn_ok:
        ext_conn_ok = False
        # Test both IPv4 and IPv6 external connectivity
        ext_targets = [
            ("8.8.8.8", 53, socket.AF_INET),
            ("1.1.1.1", 53, socket.AF_INET),
            ("2001:4860:4860::8888", 53, socket.AF_INET6),
            ("2606:4700:4700::1111", 53, socket.AF_INET6),
        ]
        for test_ip, test_port, af in ext_targets:
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(3)
            try:
                s.connect((test_ip, test_port))
                ext_conn_ok = True
                break
            except Exception:
                pass
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        if ext_conn_ok:
            return 1008, f"[ERR_API_IP_BLOCKED_OR_DOWN] 连接 API 服务器失败。原因: 外部网络连接通畅，但无法建立到 {domain} ({api_ip}:{port}) 的连接，可能是由于官方 IP 遭 GFW/防火墙 IP 阻断封锁或官方服务器宕机。"
        else:
            return 1009, "[ERR_VPS_OUTBOUND_BLOCKED] VPS 完全断网。原因: 任何外部测试连接均失败（IPv4 和 IPv6 均不可达），请检查 VPS 网卡和宿主机连接。"

    return 1010, f"[ERR_API_TLS_INTERFERENCE] HTTPS/TLS 握手被干扰。原因: 可以建立 TCP 连接但请求超时，通常是由于防火墙通过 SNI 阻断了 TLS 握手流。"


def diagnose_openvpn_failure(log_tail: list[str]) -> tuple[int, str]:
    joined_log = "\n".join(log_tail).lower()
    
    if "command not found" in joined_log or "no such file or directory" in joined_log:
        return 2001, "[ERR_OVPN_CMD_NOT_FOUND] 未找到 openvpn 命令。原因: 系统中未安装 OpenVPN 软件，或环境变量 PATH 不正确。"
    
    if "cannot allocate tun" in joined_log or "cannot open tun/tap dev" in joined_log or "cannot ioctl" in joined_log or "cannot allocate tun/tap dev" in joined_log:
        return 2009, "[ERR_OVPN_TUN_NOT_AVAILABLE] 无法创建虚拟网卡 (TUN 设备)。原因: 缺少 tun 内核模块，或当前容器(如 LXC/OpenVZ/Docker)未被宿主机授予网卡创建权限。请在 VPS 面板中启用 TUN 或联系服务商。"
        
    if "auth_failed" in joined_log or "authentication failed" in joined_log:
        return 2005, "[ERR_OVPN_AUTH_FAILED] OpenVPN 身份验证失败。原因: 节点配置的用户名密码不正确，或者该免费节点已失效/限制连接。"
        
    if "cannot resolve host address" in joined_log or "resolve: host name" in joined_log:
        return 2003, "[ERR_OVPN_DNS_RESOLVE] 节点服务器域名解析失败。原因: 本地 DNS 解析异常，或者节点域名已失效。"
        
    if "tls error: tls key negotiation failed" in joined_log or "tls error: tls handshake failed" in joined_log:
        return 2006, "[ERR_OVPN_TLS_BLOCKED] TLS 握手超时/失败。原因: 可能是由于物理链路极差导致握手包丢失，或者受 VPS 防火墙规则/网络监管(如 GFW)深度包检测拦截了 OpenVPN 协议流量。"
        
    if "connection timed out" in joined_log or "timeout" in joined_log:
        return 2004, "[ERR_OVPN_NODE_UNREACHABLE] 节点连接超时。原因: 远程节点已关机、VPS 本身出站流量被本地防火墙拦截，或者目的 IP:端口遭 ISP/GFW 屏蔽拦截。"
    if "connection refused" in joined_log:
        return 2004, "[ERR_OVPN_NODE_UNREACHABLE] 节点连接被拒绝。原因: 目的服务器未在指定端口监听，或者主动拒绝了连接。"
        
    if "options error" in joined_log:
        return 2007, "[ERR_OVPN_ROUTE_NOPULL] 获取/解析 PUSH 配置参数冲突。原因: 某些推送选项在当前版本的客户端或配置环境中不可用。"
        
    return 2010, "[ERR_OVPN_UNKNOWN] OpenVPN 其他运行时异常。原因: 连接握手期间发生其他协议错误，详细信息请查看日志尾部。"


def diagnose_local_obstructions(proxy_port: int = 7928, host: str = "127.0.0.1") -> tuple[int, str] | None:
    import sys
    # 1. 检查端口是否被占用
    is_ipv6 = ":" in host or host == ""
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    s = socket.socket(af, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, proxy_port))
    except OSError as e:
        if e.errno == 98 or e.errno == 10048 or "already in use" in str(e).lower():
            return 3005, f"[ERR_PORT_IN_USE] 本地代理端口 {proxy_port} 被占用。原因: 其他进程已抢占该端口，导致本系统代理网关启动失败。请运行 'lsof -i :{proxy_port}' 检查占用进程。"
    finally:
        try:
            s.close()
        except Exception:
            pass

    if sys.platform.startswith("linux"):
        # 2. 检查 IPv4 转发是否开启
        ip_forward_path = Path("/proc/sys/net/ipv4/ip_forward")
        if ip_forward_path.exists():
            try:
                val = ip_forward_path.read_text(encoding="utf-8").strip()
                if val == "0":
                    return 3001, "[ERR_ROUTE_FORWARD_DISABLED] 系统未开启 IPv4 流量转发。原因: /proc/sys/net/ipv4/ip_forward 值为 0，会导致 VPN 隧道内的流量无法进行正常的网络转发。"
            except Exception:
                pass

        # 3. 检查本机防火墙策略
        # 检查 UFW
        try:
            res = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0 and "Status: active" in res.stdout:
                if str(proxy_port) not in res.stdout:
                    return 3007, f"[ERR_FIREWALL_BLOCKING_FORWARD] 本机 UFW 防火墙处于激活状态，但未在规则中允许代理端口 {proxy_port}。这可能会阻断客户端的连接。"
        except Exception:
            pass

        # 检查 Firewalld
        try:
            res = subprocess.run(["systemctl", "is-active", "firewalld"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0 and res.stdout.strip() == "active":
                return 3007, "[ERR_FIREWALL_BLOCKING_FORWARD] 本机 Firewalld 防火墙正在运行。请确保您已将代理端口及 VPN 网卡(tun0)加入信任区域以避免流量被拦截。"
        except Exception:
            pass

        # 检查 iptables 默认策略
        try:
            res = subprocess.run(["iptables", "-S"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0:
                lines = res.stdout.splitlines()
                has_output_drop = False
                has_forward_drop = False
                for line in lines:
                    if line.startswith("-P OUTPUT DROP"):
                        has_output_drop = True
                    elif line.startswith("-P FORWARD DROP"):
                        has_forward_drop = True
                
                if has_output_drop:
                    return 3007, "[ERR_FIREWALL_BLOCKING_FORWARD] 本机 iptables OUTPUT 默认策略被设为 DROP。这会导致 VPS 出站数据包被静默丢弃，从而彻底阻碍网关运行。"
                if has_forward_drop:
                    return 3007, "[ERR_FIREWALL_BLOCKING_FORWARD] 本机 iptables FORWARD 默认策略被设为 DROP。且未配置相应的转发规则，这通常会拦截 VPN 网卡的流量穿透。"
        except Exception:
            pass

        # 4. 检查系统反向路径过滤 (rp_filter) 设置
        rp_all_path = Path("/proc/sys/net/ipv4/conf/all/rp_filter")
        if rp_all_path.exists():
            try:
                val = rp_all_path.read_text(encoding="utf-8").strip()
                if val == "1":
                    return 3008, "[ERR_ROUTE_RP_FILTER_STRICT] 系统启用了严格的反向路径过滤(rp_filter=1)。原因: 在启用策略路由时，严格的路径过滤会导致通过虚拟网卡 tun0 的回包被内核静默丢弃，导致连接超时。请将 net.ipv4.conf.all.rp_filter 设置为 2 或 0。"
            except Exception:
                pass

    return None
