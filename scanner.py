from scapy.all import *
import ipaddress
import sys
import time


route = conf.route.routes   
interface = conf.iface

#SCAN RESEAU-----------------------------------------------------------

def my_network() :

    network_route = None
    for details in route :
        if details[2] == "0.0.0.0" and details[3] == interface  and details[1] != 4294967295 and details[1] != 4026531840 :

            network_route = details

    if network_route is None :
        sys.exit("No network found")


    reseau = ltoa(network_route[0])
    mask = ltoa(network_route[1])

    clean_network = ipaddress.ip_network(f"{reseau}/{mask}")

    return clean_network

#SCAN NOTRE PROPRE MAC-------------------------------------------------

def my_mac():
    mac = get_if_hwaddr(interface)
    print(f"\nYour mac address is : {mac} \n")

#SCAN APPAREILS CONNECTE AU RESEAU--------------------------------------

def network_scan_devices() :
    print("Please wait a moment...")
    devices_list = []
    ans, unans = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=str(my_network())), timeout=2,verbose = 0)


    for envoye, recu in ans :
        devices_list.append({"ip": recu[ARP].psrc, "mac": recu[Ether].src})

    return devices_list

#AFFICHE LE RECAPITULATIF DES APPAREILS DEJA SCANNE--------------------

def show_devices(devices) :

    print("\nThat's your network IP/MAC composition : \n")
    for i in devices:
        print("IP : ", i["ip"],"    /    MAC : ", i["mac"])
    print("\n")

#ANALYSE DES INDICES PERMETTANT DE CONNAITRE LE TYPE D'APPAREIL SCANNE

def devices_customer(devices) :
    print("\n")
    for i in devices :
        if conf.manufdb._get_manuf(i["mac"]) != i["mac"]:
            print(f"{conf.manufdb._get_manuf(i["mac"])} : {i["mac"]}")
        else:
            print(f"{conf.manufdb._get_manuf(i["mac"])} (ip : {i["ip"]}) : Don't know the preparator")
        ttl_scan = get_ttl(i["ip"])
        open_ports = verif_ports(i["ip"])
        if not open_ports :
            print("No open ports detected")
        else :
            for port, type_appareil in open_ports :
                print(f"Port {port} : {type_appareil} (open)")
        print(f"The ttl is : {ttl_scan} so the os is : {guess_os_from_ttl(ttl_scan)} \n")
    print("\n")

def get_ttl(ip):
            
    reponse = sr1(IP(dst=ip)/ICMP(), timeout=1, verbose=0)
    if reponse is None:
        return None
    ttl = reponse[IP].ttl
    return ttl

def guess_os_from_ttl(ttl):
    if ttl is None:
        return "unknown"
    if ttl <= 64:
        return "Linux / Android / iOS / macOS"
    if ttl <= 128:
        return "Windows"
    return "Network equipment"

def verif_ports(ip) :
    ports_use = {
        3389: "Windows",
        22: "Linux/serveur",
        9100: "imprimante",
        554: "caméra",
        62078: "iPhone",
        80: "Web"
    }
    open_ports = []
    ans, unans = sr(IP(dst=ip)/TCP(sport=RandShort(), dport=list(ports_use.keys()), flags="S"), timeout=2, verbose=0)
    for envoye, recu in ans :
        if TCP in recu :
            if recu[TCP].flags == "SA" :
                port = envoye[TCP].dport
                open_ports.append((port, ports_use[port]))

    return open_ports

#SCAN DE PORTS DES APPAREILS-------------------------------------------

def scan_port(ip, ports) : 
    print("\n Please wait a moment...")
    ans, unans = sr(IP(dst=ip)/TCP(sport=RandShort(),dport=ports,flags="S"),timeout=2, verbose=0)
    for envoye, recu in ans :
        if TCP in recu :
            if recu[TCP].flags == "SA" :
                print(ip, " : ", envoye[TCP].dport)
    print("\n")

devices = []

#VERIFIE QUE L'IP ENTREE EST CORRECT-----------------------------------

def verif_ip(ip):

    ip = ip.replace(" ","")
    try : 
        ipaddress.ip_address(ip)
    except ValueError :
        sys.exit(f"\n That's not a correct ip - {ip} - is not correct... \n")
    return ip

#MENU PRINCIPAL // NAVIGUATION DANS LES DIFFERENTS MENU----------------

while True :
    #Intro
    print("Welcome To Neo-Scanner -- What do you want to do ? -- : \n\n Press : \n A (to know your network) \n B (to know your mac address) \n C (to know all the devices on your network) \n D (to know the customers of all devices) \n E (to scan ports of devices) \n stop (to end the scrypt)")
    choice = input("\n you have to choose, enter your choice and press enter : ")

    #premiers choix - premier menu
    if choice == "A" or choice == "a" :
        print(f"\n That's your network : {my_network()} \n")

    elif choice == "B" or choice == "b" : 
        my_mac()

    elif choice == "C" or choice == "c" :
        devices = network_scan_devices()
        show_devices(devices)

    elif choice == "D" or choice == "d" :
        if not devices :
            devices = network_scan_devices()
        devices_customer(devices)

    elif choice == "E" or choice == "e" :

        if not devices :
            devices = network_scan_devices()

        show_devices(devices)
        choice_ip = input("Choose an IP in your network composition : ")
        choice_type_port = input("if you prefer scan one port enter A or if you prefer to choose a range enter B : ")

        #Menu E 
        if choice_type_port == "A" or choice_type_port == "a"  :
            choice_one_port = 0

            while choice_one_port < 1 or choice_one_port > 65535 :
                choice_one_port = int(input("choose one port between 1 and 65 535 : "))
            scan_port(verif_ip(choice_ip), choice_one_port)
            

        elif choice_type_port == "B" or choice_type_port == "b"  :
            first_choice = 0
            second_choice = 0
            first_choice = int(input("Choose the first port of your range : "))

            while first_choice  < 1 or first_choice > 65535 :
                first_choice = int(input("choose one port between 1 and 65 535 : "))
            second_choice = int(input("Choose the last port of your range : "))

            while second_choice < 1 or second_choice > 65535 :
                second_choice = int(input("choose one port between 1 and 65 535 : "))
            scan_port(verif_ip(choice_ip), (first_choice, second_choice))
        else :
            print("You don't enter A or B...")


    elif choice == "stop" :
        sys.exit("\n Programm stop.\n")

    else :
        print("\n Please enter one of the choices on the top... \n")
