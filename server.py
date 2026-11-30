"""RUSTEME Unified SysAdmin Portal Server (rusteme.local.net).
Python 3.9+; standard library only (optional 'ldap3' for live Active Directory LDAPS auth).
Features:
- Multi-admin RBAC: admin (GG_Portal_Admins) / helpdesk (GG_Helpdesk) / auditor (GG_Auditors)
- Active Directory (DC1 10.10.110.11 / DC2 10.10.110.12) LDAPS auth with local SQLite fallback
- Brute-force Rate Limiter (5 failed attempts / 60s -> 120s IP lock)
- Optimistic Locking (HTTP 409 on concurrent edits) & Global Audit Log (/api/audit)
"""
import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import sqlite3
import ssl
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / 'rusteme.sqlite3'
CATEGORIES = {'CORE-SW', 'MAIN-RTR', 'ISP-RTR', 'SW-01-IT', 'SW-02-HR', 'SW-03-FINANCE', 'SW-04-ENGINEERING', 'SW-05-ADMIN', 'SW-06-MANAGERS', 'SW-07-FACTORY', 'SW-08-LOGISTICS'}
ROLES = {'admin', 'helpdesk', 'auditor'}
SEED = [('CORE-SW', 'Негізгі баптау және SSH', 'hostname CORE-SW\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('CORE-SW', 'Spanning Tree', 'spanning-tree mode pvst\nspanning-tree vlan 1,10,20,30,40,50,60,70,80,110,150,200,210,250,999 root primary'), ('CORE-SW', 'Syslog', 'logging 10.10.110.40'), ('CORE-SW', 'VLAN базасы', 'vlan 10\n name IT-Department\nexit\nvlan 20\n name HR-Department\nexit\nvlan 30\n name Finance-Department\nexit\nvlan 40\n name Engineering-Department\nexit\nvlan 50\n name Administration-Department\nexit\nvlan 60\n name Managers-Department\nexit\nvlan 70\n name Factory-Department\nexit\nvlan 80\n name Logistics-Department\nexit\nvlan 110\n name SERVERS\nexit\nvlan 150\n name VOICE\nexit\nvlan 200\n name CCTV\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('CORE-SW', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_MAIN_RTR\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 10,20,30,40,50,60,70,80,110,150,200,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/1', 'interface FastEthernet0/1\n description TO_SW_01_IT\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 10,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/2', 'interface FastEthernet0/2\n description TO_SW_02_HR\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 20,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/3', 'interface FastEthernet0/3\n description TO_SW_03_FINANCE\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 30,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/4', 'interface FastEthernet0/4\n description TO_SW_04_ENGINEERING\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 40,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/5', 'interface FastEthernet0/5\n description TO_SW_05_ADMIN\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 50,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/6', 'interface FastEthernet0/6\n description TO_SW_06_MANAGERS\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 60,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/7', 'interface FastEthernet0/7\n description TO_SW_07_FACTORY\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 70,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/8', 'interface FastEthernet0/8\n description TO_SW_08_LOGISTICS\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 80,150,210,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/9', 'interface FastEthernet0/9\n description TO_SW_CCTV_01\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 200,250,999\n no shutdown\nexit'), ('CORE-SW', 'Trunk · FastEthernet0/10', 'interface FastEthernet0/10\n description TO_SW_CCTV_02\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 200,250,999\n no shutdown\nexit'), ('CORE-SW', 'Сервер порттары', 'interface range FastEthernet0/11 - 18\n description SERVER_VLAN_110\n switchport mode access\n switchport access vlan 110\n spanning-tree portfast\n no shutdown\nexit'), ('CORE-SW', 'Бос порттар', 'interface range FastEthernet0/19 - 24\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('CORE-SW', 'Басқару · VLAN 250', 'interface Vlan250\n description CORE_MANAGEMENT\n ip address 10.10.250.2 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('MAIN-RTR', 'Негізгі баптау және SSH', 'hostname MAIN-RTR\nno ip domain-lookup\nservice dhcp\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 4\n login local\n transport input ssh\nexit'), ('MAIN-RTR', 'Syslog', 'logging 10.10.110.40\nlogging trap informational'), ('MAIN-RTR', 'Интерфейс · GigabitEthernet0/0', 'interface GigabitEthernet0/0\n description TO_ISP_RTR\n ip address 203.0.113.2 255.255.255.252\n ip nat outside\n no shutdown\nexit'), ('MAIN-RTR', 'Интерфейс · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_GI0_1\n no ip address\n no shutdown\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 10', 'interface GigabitEthernet0/1.10\n encapsulation dot1Q 10\n ip address 10.10.10.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 20', 'interface GigabitEthernet0/1.20\n encapsulation dot1Q 20\n ip address 10.10.20.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 30', 'interface GigabitEthernet0/1.30\n encapsulation dot1Q 30\n ip address 10.10.30.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 40', 'interface GigabitEthernet0/1.40\n encapsulation dot1Q 40\n ip address 10.10.40.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 50', 'interface GigabitEthernet0/1.50\n encapsulation dot1Q 50\n ip address 10.10.50.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 60', 'interface GigabitEthernet0/1.60\n encapsulation dot1Q 60\n ip address 10.10.60.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 70', 'interface GigabitEthernet0/1.70\n encapsulation dot1Q 70\n ip address 10.10.70.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 80', 'interface GigabitEthernet0/1.80\n encapsulation dot1Q 80\n ip address 10.10.80.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 110', 'interface GigabitEthernet0/1.110\n encapsulation dot1Q 110\n ip address 10.10.110.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 150', 'interface GigabitEthernet0/1.150\n encapsulation dot1Q 150\n ip address 10.10.150.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 200', 'interface GigabitEthernet0/1.200\n encapsulation dot1Q 200\n ip address 10.10.200.1 255.255.255.0\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 210', 'interface GigabitEthernet0/1.210\n encapsulation dot1Q 210\n ip address 10.10.210.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Шлюз · VLAN 250', 'interface GigabitEthernet0/1.250\n encapsulation dot1Q 250\n ip address 10.10.250.1 255.255.255.0\nexit'), ('MAIN-RTR', 'Әдепкі маршрут', 'ip route 0.0.0.0 0.0.0.0 203.0.113.1'), ('MAIN-RTR', 'DHCP · резерв', 'ip dhcp excluded-address 10.10.10.1 10.10.10.99\nip dhcp excluded-address 10.10.20.1 10.10.20.99\nip dhcp excluded-address 10.10.30.1 10.10.30.99\nip dhcp excluded-address 10.10.40.1 10.10.40.99\nip dhcp excluded-address 10.10.50.1 10.10.50.99\nip dhcp excluded-address 10.10.60.1 10.10.60.99\nip dhcp excluded-address 10.10.70.1 10.10.70.99\nip dhcp excluded-address 10.10.80.1 10.10.80.99\nip dhcp excluded-address 10.10.150.1 10.10.150.99\nip dhcp excluded-address 10.10.200.1 10.10.200.99\nip dhcp excluded-address 10.10.210.1 10.10.210.99'), ('MAIN-RTR', 'DHCP · IT-Department', 'ip dhcp pool IT-Department\n network 10.10.10.0 255.255.255.0\n default-router 10.10.10.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · HR-Department', 'ip dhcp pool HR-Department\n network 10.10.20.0 255.255.255.0\n default-router 10.10.20.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · Finance-Department', 'ip dhcp pool Finance-Department\n network 10.10.30.0 255.255.255.0\n default-router 10.10.30.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · Engineering-Department', 'ip dhcp pool Engineering-Department\n network 10.10.40.0 255.255.255.0\n default-router 10.10.40.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · Administration-Department', 'ip dhcp pool Administration-Department\n network 10.10.50.0 255.255.255.0\n default-router 10.10.50.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · Managers-Department', 'ip dhcp pool Managers-Department\n network 10.10.60.0 255.255.255.0\n default-router 10.10.60.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · Factory-Department', 'ip dhcp pool Factory-Department\n network 10.10.70.0 255.255.255.0\n default-router 10.10.70.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · Logistics-Department', 'ip dhcp pool Logistics-Department\n network 10.10.80.0 255.255.255.0\n default-router 10.10.80.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'DHCP · VOICE-Phones', 'ip dhcp pool VOICE-Phones\n network 10.10.150.0 255.255.255.0\n default-router 10.10.150.1\n option 150 ip 10.10.150.1\nexit'), ('MAIN-RTR', 'DHCP · CCTV-Cameras', 'ip dhcp pool CCTV-Cameras\n network 10.10.200.0 255.255.255.0\n default-router 10.10.200.1\nexit'), ('MAIN-RTR', 'DHCP · WIFI-Clients', 'ip dhcp pool WIFI-Clients\n network 10.10.210.0 255.255.255.0\n default-router 10.10.210.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'NAT / PAT', 'access-list 1 permit 10.10.10.0 0.0.0.255\naccess-list 1 permit 10.10.20.0 0.0.0.255\naccess-list 1 permit 10.10.30.0 0.0.0.255\naccess-list 1 permit 10.10.40.0 0.0.0.255\naccess-list 1 permit 10.10.50.0 0.0.0.255\naccess-list 1 permit 10.10.60.0 0.0.0.255\naccess-list 1 permit 10.10.70.0 0.0.0.255\naccess-list 1 permit 10.10.80.0 0.0.0.255\naccess-list 1 permit 10.10.110.0 0.0.0.255\naccess-list 1 permit 10.10.150.0 0.0.0.255\naccess-list 1 permit 10.10.210.0 0.0.0.255\nip nat inside source list 1 interface GigabitEthernet0/0 overload'), ('MAIN-RTR', 'Inter-VLAN ACL', 'ip access-list extended ACL-CCTV-IN\n permit ip 10.10.200.0 0.0.0.255 host 10.10.110.40\n permit tcp 10.10.200.0 0.0.0.255 10.10.10.0 0.0.0.255 established\n deny ip 10.10.200.0 0.0.0.255 10.10.0.0 0.0.255.255\n permit ip any any\nexit\ninterface GigabitEthernet0/1.200\n ip access-group ACL-CCTV-IN in\nexit\nip access-list extended ACL-USER-VLAN-IN\n deny ip any 10.10.250.0 0.0.0.255\n deny ip any 10.10.200.0 0.0.0.255\n permit ip any any\nexit\ninterface GigabitEthernet0/1.20\n ip access-group ACL-USER-VLAN-IN in\nexit\ninterface GigabitEthernet0/1.30\n ip access-group ACL-USER-VLAN-IN in\nexit\ninterface GigabitEthernet0/1.40\n ip access-group ACL-USER-VLAN-IN in\nexit\ninterface GigabitEthernet0/1.50\n ip access-group ACL-USER-VLAN-IN in\nexit\ninterface GigabitEthernet0/1.60\n ip access-group ACL-USER-VLAN-IN in\nexit\ninterface GigabitEthernet0/1.70\n ip access-group ACL-USER-VLAN-IN in\nexit\ninterface GigabitEthernet0/1.80\n ip access-group ACL-USER-VLAN-IN in\nexit\ninterface GigabitEthernet0/1.210\n ip access-group ACL-USER-VLAN-IN in\nexit'), ('MAIN-RTR', 'Wi-Fi · шлюзді қалпына келтіру', 'interface GigabitEthernet0/1.210\n encapsulation dot1Q 210\n ip address 10.10.210.1 255.255.255.0\n ip nat inside\nexit'), ('MAIN-RTR', 'Wi-Fi · DHCP қалпына келтіру', 'ip dhcp excluded-address 10.10.210.1 10.10.210.99\nip dhcp pool WIFI-Clients\n network 10.10.210.0 255.255.255.0\n default-router 10.10.210.1\n dns-server 10.10.110.11 10.10.110.12\nexit'), ('MAIN-RTR', 'CCTV · статикалық IP резерві', 'ip dhcp excluded-address 10.10.200.100 10.10.200.149'), ('MAIN-RTR', 'CME · төрт телефон', 'telephony-service\n max-ephones 4\n max-dn 4\n ip source-address 10.10.150.1 port 2000\n auto assign 1 to 4\n create cnf-files\nexit\nephone-dn 1\n number 1001\nexit\nephone-dn 2\n number 1002\nexit\nephone-dn 3\n number 1003\nexit\nephone-dn 4\n number 1004\nexit'), ('ISP-RTR', 'Негізгі баптау және SSH', 'hostname ISP-RTR\nno ip domain-lookup\nenable secret <SECRET>\nservice password-encryption\nip domain-name isp.local\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 4\n login local\n transport input ssh\nexit'), ('ISP-RTR', 'Интерфейс · GigabitEthernet0/0', 'interface GigabitEthernet0/0\n description TO_MAIN_RTR_GI0_0\n ip address 203.0.113.1 255.255.255.252\n no shutdown\nexit'), ('ISP-RTR', 'Интерфейс · Loopback0', 'interface Loopback0\n description TEST_EXTERNAL_HOST\n ip address 198.51.100.10 255.255.255.255\n no shutdown\nexit'), ('SW-01-IT', 'Негізгі баптау және SSH', 'hostname SW-01-IT\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-01-IT', 'Syslog', 'logging 10.10.110.40'), ('SW-01-IT', 'VLAN базасы', 'vlan 10\n name IT-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-01-IT', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 10\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-01-IT', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-01\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-01-IT', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-01-IT', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_1\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 10,150,210,250,999\n no shutdown\nexit'), ('SW-01-IT', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.11 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-02-HR', 'Негізгі баптау және SSH', 'hostname SW-02-HR\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-02-HR', 'Syslog', 'logging 10.10.110.40'), ('SW-02-HR', 'VLAN базасы', 'vlan 20\n name HR-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-02-HR', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 20\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-02-HR', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-02\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-02-HR', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-02-HR', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_2\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 20,150,210,250,999\n no shutdown\nexit'), ('SW-02-HR', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.12 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-03-FINANCE', 'Негізгі баптау және SSH', 'hostname SW-03-FINANCE\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-03-FINANCE', 'Syslog', 'logging 10.10.110.40'), ('SW-03-FINANCE', 'VLAN базасы', 'vlan 30\n name Finance-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-03-FINANCE', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 30\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-03-FINANCE', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-03\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-03-FINANCE', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-03-FINANCE', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_3\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 30,150,210,250,999\n no shutdown\nexit'), ('SW-03-FINANCE', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.13 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-04-ENGINEERING', 'Негізгі баптау және SSH', 'hostname SW-04-ENGINEERING\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-04-ENGINEERING', 'Syslog', 'logging 10.10.110.40'), ('SW-04-ENGINEERING', 'VLAN базасы', 'vlan 40\n name Engineering-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-04-ENGINEERING', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 40\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-04-ENGINEERING', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-04\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-04-ENGINEERING', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-04-ENGINEERING', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_4\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 40,150,210,250,999\n no shutdown\nexit'), ('SW-04-ENGINEERING', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.14 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-05-ADMIN', 'Негізгі баптау және SSH', 'hostname SW-05-ADMIN\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-05-ADMIN', 'Syslog', 'logging 10.10.110.40'), ('SW-05-ADMIN', 'VLAN базасы', 'vlan 50\n name Administration-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-05-ADMIN', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 50\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-05-ADMIN', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-05\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-05-ADMIN', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-05-ADMIN', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_5\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 50,150,210,250,999\n no shutdown\nexit'), ('SW-05-ADMIN', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.15 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-06-MANAGERS', 'Негізгі баптау және SSH', 'hostname SW-06-MANAGERS\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-06-MANAGERS', 'Syslog', 'logging 10.10.110.40'), ('SW-06-MANAGERS', 'VLAN базасы', 'vlan 60\n name Managers-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-06-MANAGERS', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 60\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-06-MANAGERS', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-06\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-06-MANAGERS', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-06-MANAGERS', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_6\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 60,150,210,250,999\n no shutdown\nexit'), ('SW-06-MANAGERS', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.16 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-07-FACTORY', 'Негізгі баптау және SSH', 'hostname SW-07-FACTORY\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-07-FACTORY', 'Syslog', 'logging 10.10.110.40'), ('SW-07-FACTORY', 'VLAN базасы', 'vlan 70\n name Factory-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-07-FACTORY', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 70\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-07-FACTORY', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-07\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-07-FACTORY', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-07-FACTORY', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_7\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 70,150,210,250,999\n no shutdown\nexit'), ('SW-07-FACTORY', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.17 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-08-LOGISTICS', 'Негізгі баптау және SSH', 'hostname SW-08-LOGISTICS\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-08-LOGISTICS', 'Syslog', 'logging 10.10.110.40'), ('SW-08-LOGISTICS', 'VLAN базасы', 'vlan 80\n name Logistics-Department\nexit\nvlan 150\n name VOICE\nexit\nvlan 210\n name WI-FI\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-08-LOGISTICS', 'Data және Voice порттары', 'interface range FastEthernet0/1 - 18\n description CLIENT_DATA_VOICE_DYNAMIC\n switchport mode access\n switchport access vlan 80\n switchport voice vlan 150\n spanning-tree portfast\n no shutdown\nexit'), ('SW-08-LOGISTICS', 'Wi-Fi · AP порты', 'interface FastEthernet0/19\n description ACCESS_POINT_AP-08\n switchport mode access\n switchport access vlan 210\n no switchport voice vlan\n spanning-tree portfast\n no shutdown\nexit'), ('SW-08-LOGISTICS', 'Бос порттар', 'interface range FastEthernet0/20 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-08-LOGISTICS', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_8\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 80,150,210,250,999\n no shutdown\nexit'), ('SW-08-LOGISTICS', 'Басқару · VLAN 250', 'interface Vlan250\n description SWITCH_MANAGEMENT\n ip address 10.10.250.18 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-CCTV-01', 'Негізгі баптау және SSH', 'hostname SW-CCTV-01\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-CCTV-01', 'Syslog', 'logging 10.10.110.40'), ('SW-CCTV-01', 'VLAN базасы', 'vlan 200\n name CCTV\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-CCTV-01', 'CCTV · камера порттары', 'interface range FastEthernet0/1 - 16\n description CCTV_CAMERA_PORT\n switchport mode access\n switchport access vlan 200\n spanning-tree portfast\n no shutdown\nexit'), ('SW-CCTV-01', 'Бос порттар', 'interface range FastEthernet0/17 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-CCTV-01', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_9\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 200,250,999\n no shutdown\nexit'), ('SW-CCTV-01', 'Басқару · VLAN 250', 'interface Vlan250\n ip address 10.10.250.19 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1'), ('SW-CCTV-02', 'Негізгі баптау және SSH', 'hostname SW-CCTV-02\nno ip domain-lookup\nvtp mode transparent\nenable secret <SECRET>\nservice password-encryption\nip domain-name rusteme.local.net\nusername netadmin privilege 15 secret <SECRET>\ncrypto key generate rsa modulus 2048\nline vty 0 15\n login local\n transport input ssh\nexit'), ('SW-CCTV-02', 'Syslog', 'logging 10.10.110.40'), ('SW-CCTV-02', 'VLAN базасы', 'vlan 200\n name CCTV\nexit\nvlan 250\n name Management\nexit\nvlan 999\n name Native-Unused\nexit'), ('SW-CCTV-02', 'CCTV · камера порттары', 'interface range FastEthernet0/1 - 16\n description CCTV_CAMERA_PORT\n switchport mode access\n switchport access vlan 200\n spanning-tree portfast\n no shutdown\nexit'), ('SW-CCTV-02', 'Бос порттар', 'interface range FastEthernet0/17 - 24\n description UNUSED_SHUTDOWN\n switchport mode access\n switchport access vlan 999\n shutdown\nexit\ninterface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 999\n shutdown\nexit'), ('SW-CCTV-02', 'Trunk · GigabitEthernet0/1', 'interface GigabitEthernet0/1\n description TO_CORE_FA0_10\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 200,250,999\n no shutdown\nexit'), ('SW-CCTV-02', 'Басқару · VLAN 250', 'interface Vlan250\n ip address 10.10.250.20 255.255.255.0\n no shutdown\nexit\nip default-gateway 10.10.250.1')]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  name TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  salt TEXT NOT NULL,
  verifier TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commands(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  version INTEGER NOT NULL DEFAULT 1,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  code TEXT NOT NULL,
  UNIQUE(category, title)
);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
  actor TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '-',
  action TEXT NOT NULL DEFAULT 'IOS_UPDATE',
  command_id INTEGER,
  title TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  code TEXT NOT NULL DEFAULT ''
);
"""

FAILED_LOGINS = defaultdict(list)
LOCKED_IPS = {}
AD_CONFIG = {'server': None, 'domain': 'rusteme.local.net'}


def connect():
    db = sqlite3.connect(DATABASE, timeout=10)
    db.execute('PRAGMA journal_mode=WAL')
    return db


def verifier(password, salt_hex):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt_hex), 200000).hex()


def add_user(name, role, password):
    if not name or role not in ROLES or len(password) < 12:
        raise ValueError('Қолданушы, рөл немесе 12+ таңбалы құпиясөз қате.')
    salt = os.urandom(16).hex()
    with connect() as db:
        db.execute('INSERT INTO users(name,role,salt,verifier) VALUES(?,?,?,?)', (name, role, salt, verifier(password, salt)))


def initialize():
    with connect() as db:
        db.executescript(SCHEMA)
        if not db.execute('SELECT 1 FROM commands LIMIT 1').fetchone():
            db.executemany('INSERT OR IGNORE INTO commands(category,title,code) VALUES(?,?,?)', SEED)


def try_ad_auth(username, password):
    if not AD_CONFIG['server']:
        return None
    try:
        import ldap3  # optional enterprise dependency
        upn = username if '@' in username else f"{username}@{AD_CONFIG['domain']}"
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED)
        srv = ldap3.Server(AD_CONFIG['server'], port=636, use_ssl=True, tls=tls, connect_timeout=3)
        with ldap3.Connection(srv, user=upn, password=password, auto_bind=True) as conn:
            dc_dn = ','.join(f'DC={p}' for p in AD_CONFIG['domain'].split('.'))
            sam = username.split('@')[0]
            conn.search(dc_dn, f'(sAMAccountName={sam})', attributes=['memberOf'])
            groups = ' '.join(str(g) for g in (conn.entries[0].memberOf if conn.entries else []))
            if 'GG_Portal_Admins' in groups or 'Domain Admins' in groups:
                return upn, 'admin'
            if 'GG_Helpdesk' in groups:
                return upn, 'helpdesk'
            if 'GG_Auditors' in groups:
                return upn, 'auditor'
    except Exception:
        return None
    return None


class Portal(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_data(self, code, payload, ctype='application/json; charset=utf-8'):
        body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'SAMEORIGIN')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def identity(self):
        ip = self.client_address[0]
        now = time.time()
        if LOCKED_IPS.get(ip, 0) > now:
            self.send_data(429, {'error': 'Тым көп қате әрекет. 2 минут күтіңіз.'})
            return None
        auth = self.headers.get('Authorization', '')
        try:
            scheme, encoded = auth.split(' ', 1)
            if scheme.lower() != 'basic':
                raise ValueError()
            name, password = base64.b64decode(encoded, validate=True).decode().split(':', 1)
            ad_user = try_ad_auth(name, password)
            if ad_user:
                FAILED_LOGINS.pop(ip, None)
                return ad_user
            with connect() as db:
                row = db.execute('SELECT role,salt,verifier FROM users WHERE name=?', (name,)).fetchone()
            if row and hmac.compare_digest(row[2], verifier(password, row[1])):
                FAILED_LOGINS.pop(ip, None)
                return name, row[0]
            FAILED_LOGINS[ip] = [t for t in FAILED_LOGINS[ip] if now - t < 60]
            FAILED_LOGINS[ip].append(now)
            if len(FAILED_LOGINS[ip]) >= 5:
                LOCKED_IPS[ip] = now + 120
        except (ValueError, binascii.Error):
            pass
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="RUSTEME AD Portal"')
        self.end_headers()
        return None

    def do_GET(self):
        user = self.identity()
        if not user:
            return
        name, role = user
        if self.path in ('/', '/index.html'):
            phtml = self.server.portal_html.replace('<html lang="kk"', f'<html data-shared="{role}" data-actor="{name}" lang="kk"', 1)
            self.send_data(200, phtml.encode(), 'text/html; charset=utf-8')
        elif self.path == '/api/catalog':
            with connect() as db:
                rows = db.execute('SELECT id,version,category,title,code FROM commands ORDER BY id').fetchall()
                history = db.execute('SELECT command_id,at,actor,version,code FROM audit WHERE command_id IS NOT NULL ORDER BY id').fetchall()
            self.send_data(200, dict(name=name, role=role, rows=rows, history=history))
        elif self.path == '/api/audit':
            with connect() as db:
                events = db.execute('SELECT id,at,actor,ip,action,title,version FROM audit ORDER BY id DESC LIMIT 100').fetchall()
            self.send_data(200, dict(events=events))
        elif self.path.startswith('/docs/') and self.path.endswith('.pdf'):
            fname = os.path.basename(self.path)
            fpath = ROOT / 'docs' / fname
            if fpath.is_file():
                self.send_data(200, fpath.read_bytes(), 'application/pdf')
            else:
                self.send_data(404, {})
        elif self.path == '/favicon.svg' and (ROOT / 'favicon.svg').is_file():
            self.send_data(200, (ROOT / 'favicon.svg').read_bytes(), 'image/svg+xml')
        else:
            self.send_data(404, {})

    def do_POST(self):
        user = self.identity()
        if not user:
            return
        if self.path != '/api/catalog':
            return self.send_data(404, {})
        if user[1] != 'admin':
            return self.send_data(403, {'error': 'Өзгерту құқығы тек GG_Portal_Admins рөліне берілген.'})
        if self.headers.get('X-Portal-Write') != '1' or self.headers.get_content_type() != 'application/json':
            return self.send_data(403, {'error': 'Сұрау қабылданбады.'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 100000:
                raise ValueError()
            data = json.loads(self.rfile.read(size))
            category, title, code = data['values']
            if not all(isinstance(x, str) and x.strip() for x in (category, title, code)) or category not in CATEGORIES or len(title) > 200 or len(code) > 50000:
                raise ValueError()
            ident, base = data['id'], data['version']
            if ident is not None and (type(ident) != int or type(base) != int):
                raise ValueError()
        except (ValueError, TypeError, KeyError):
            return self.send_data(400, {'error': 'Атауды, санатты және код көлемін тексеріңіз.'})
        with connect() as db:
            changed = db.execute('UPDATE commands SET code=?,version=version+1 WHERE id=? AND category=? AND title=? AND version=?', (code, ident, category, title, base)).rowcount
            if not changed:
                return self.send_data(409, {'error': 'Нұсқа өзгерген. Өз мәтініңізді көшіріп алып, қойманы қайта ашыңыз.'})
            version = base + 1
            event = db.execute('INSERT INTO audit(actor,ip,action,command_id,title,version,code) VALUES(?,?,?,?,?,?,?)', (user[0], self.client_address[0], 'IOS_UPDATE', ident, f'{category} / {title}', version, code))
            at = db.execute('SELECT at FROM audit WHERE id=?', (event.lastrowid,)).fetchone()[0]
        self.send_data(200, {'id': ident, 'version': version, 'actor': user[0], 'at': at})


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='action', required=True)
    user = sub.add_parser('user')
    user.add_argument('name')
    user.add_argument('role', choices=['admin', 'helpdesk', 'auditor'])
    serve = sub.add_parser('serve')
    serve.add_argument('--html', default='index.html')
    serve.add_argument('--host', default='127.0.0.1')
    serve.add_argument('--port', type=int, default=8765)
    serve.add_argument('--cert')
    serve.add_argument('--key')
    serve.add_argument('--ad-server', help='DC1 IP for LDAPS, e.g. 10.10.110.11')
    serve.add_argument('--ad-domain', default='rusteme.local.net')
    args = parser.parse_args()
    initialize()
    if args.action == 'user':
        password = getpass.getpass('Password (12+): ')
        if password != getpass.getpass('Repeat password: '):
            parser.error('Құпиясөздер сәйкес келмеді.')
        try:
            add_user(args.name, args.role, password)
        except (ValueError, sqlite3.IntegrityError) as exc:
            parser.error(str(exc))
        return
    AD_CONFIG['server'] = args.ad_server
    AD_CONFIG['domain'] = args.ad_domain
    secure = bool(args.cert and args.key)
    if bool(args.cert) != bool(args.key) or not secure and not ipaddress.ip_address(args.host).is_loopback:
        parser.error('LAN: --cert және --key қажет.')
    html = (ROOT / args.html).read_text(encoding='utf8')
    server = ThreadingHTTPServer((args.host, args.port), Portal)
    server.portal_html = html
    if secure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f'{"https" if secure else "http"}://{args.host}:{args.port}', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
