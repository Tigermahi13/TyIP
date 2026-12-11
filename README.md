## TyIP

## Features

   ● Lightweight tool
   ● Automatically run tor
   ● Rotate IP address automatically
   ● Show geo-location
   ● Show validity of IP address

## Installation

### Termux (Android)
```bash
pkg update && pkg install -y git python tor
git clone https://github.com/Tigermahi13/TyIP.git
cd TyIP
chmod +x TyIP.py
cat << 'EOF' > $PREFIX/bin/tyip
#!/data/data/com.termux/files/usr/bin/bash
python3 ~/TyIP/TyIP.py "$@"
EOF
chmod +x $PREFIX/bin/tyip
```

###Linux(Ubuntu/Kali/Debian)
```bash
sudo apt update && sudo apt install -y git python3 tor
git clone https://github.com/Tigermahi13/TyIP.git
cd TyIP
chmod +x TyIP.py
sudo ln -sf "$(pwd)/TyIP.py" /usr/local/bin/tyip
```

### Windows (Git Bash / PowerShell)
```bash
git clone https://github.com/Tigermahi13/TyIP.git
cd TyIP
python TyIP.py
```
 N.B.: Ensure python3 is installed and Tor is running locally on 127.0.0.1:9050 if using Tor features.

## Disclaimer
You need key to unlock this tool on your device.To get the code, you need to message me on my instagram accout.
Here is my instagram account link: https://www.instagram.com/mahisec_13?evlk=N3d1bHg2Y25wMjFm

Tell me the device ID you have gotten on your terminal and then DM me. I will give you your key.

Thank you for using this tool. Hack ethically.

⚠️⚠️This tool is developed strictly for educational, research, and authorized security auditing purposes. The author and Team Bangladesh 26 are not responsible for any misuse of this software.

## Author

**Mahi** (`@mahisec_13`)  
*Certified in OSINT & Digital Forensics | Security Tool Developer*  
Founder, CEO & Admin, **Team Bangladesh 26** (`@team_bangladesh_26`) | Regional Representative, **Hacker Prison 2026 & JSH Cyber Community**

- GitHub: [@TigerMahi13](https://github.com/TigerMahi13)
- Instagram: [@mahisec_13](https://www.instagram.com/mahisec_13?evlk=N3d1bHg2Y25wMjFm) | [@team_bangladesh_26](https://www.instagram.com/team_bangladesh_26?gwpx=MWxtc2Jib20wOHNwNA==)

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
