Local Network Exposure Checker. This is a localhost tcp checker that showcases available ports on your device. Do not scan outside of localhost. This script is for checking specific ports that are available on your device for security purposes. 

Features banner collection, TCP scans, txt parsing, and logs scans. Will save findings into a .txt file.

Requires: 
Python version 3.10+ 
Any python IDE or any terminal
requests
socket
datetime
targets.txt (already supplied)
ports.txt (already supplied)
local_test_services.py (required for banner collection and HTTP check)

Project is ran by pressing "run code" on a python IDE or typing "python local_network_exposure.py" on windows (or "python3 local_network_exposure").
