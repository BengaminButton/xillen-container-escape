#!/usr/bin/env python3
"""
XILLEN Container Escape - Выход из контейнеров
Author: @Bengamin_Button
Team: @XillenAdapter
"""

import os
import sys
import time
import subprocess
import platform
import psutil
import json
from pathlib import Path

class ContainerEscape:
    def __init__(self):
        self.escape_techniques = []
        self.detection_results = {}
        self.escape_vectors = []
        
    def detect_container_environment(self):
        """Определение типа контейнерной среды"""
        print("[+] Detecting container environment...")
        
        # Проверка Docker
        if self.is_docker_container():
            self.detection_results["container_type"] = "Docker"
            print("    [+] Docker container detected")
        elif self.is_lxc_container():
            self.detection_results["container_type"] = "LXC"
            print("    [+] LXC container detected")
        elif self.is_podman_container():
            self.detection_results["container_type"] = "Podman"
            print("    [+] Podman container detected")
        elif self.is_kubernetes_pod():
            self.detection_results["container_type"] = "Kubernetes"
            print("    [+] Kubernetes pod detected")
        else:
            self.detection_results["container_type"] = "Unknown"
            print("    [-] No container detected")
            
        # Проверка дополнительных признаков
        self.check_container_indicators()
        
    def is_docker_container(self):
        """Проверка на Docker контейнер"""
        try:
            # Проверка .dockerenv файла
            if os.path.exists("/.dockerenv"):
                return True
                
            # Проверка cgroup
            with open("/proc/1/cgroup", "r") as f:
                content = f.read()
                if "docker" in content:
                    return True
                    
            # Проверка hostname
            hostname = subprocess.check_output(["hostname"], text=True).strip()
            if len(hostname) == 64:  # Docker генерирует длинные hostname
                return True
                
        except Exception:
            pass
        return False
        
    def is_lxc_container(self):
        """Проверка на LXC контейнер"""
        try:
            # Проверка cgroup
            with open("/proc/1/cgroup", "r") as f:
                content = f.read()
                if "lxc" in content:
                    return True
                    
            # Проверка переменных окружения
            if "container" in os.environ and "lxc" in os.environ["container"]:
                return True
                
        except Exception:
            pass
        return False
        
    def is_podman_container(self):
        """Проверка на Podman контейнер"""
        try:
            # Проверка cgroup
            with open("/proc/1/cgroup", "r") as f:
                content = f.read()
                if "libpod" in content:
                    return True
                    
        except Exception:
            pass
        return False
        
    def is_kubernetes_pod(self):
        """Проверка на Kubernetes pod"""
        try:
            # Проверка переменных окружения
            k8s_vars = ["KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"]
            if any(var in os.environ for var in k8s_vars):
                return True
                
            # Проверка файлов
            if os.path.exists("/var/run/secrets/kubernetes.io/"):
                return True
                
        except Exception:
            pass
        return False
        
    def check_container_indicators(self):
        """Проверка дополнительных индикаторов контейнера"""
        print("    [+] Checking container indicators...")
        
        indicators = {
            "cgroup_docker": False,
            "cgroup_lxc": False,
            "mounts_docker": False,
            "proc_docker": False,
            "devices_limited": False,
            "network_namespace": False
        }
        
        try:
            # Проверка cgroup
            with open("/proc/1/cgroup", "r") as f:
                content = f.read()
                indicators["cgroup_docker"] = "docker" in content
                indicators["cgroup_lxc"] = "lxc" in content
                
            # Проверка mounts
            with open("/proc/mounts", "r") as f:
                content = f.read()
                indicators["mounts_docker"] = "docker" in content
                
            # Проверка /proc
            if os.path.exists("/proc"):
                proc_entries = os.listdir("/proc")
                indicators["proc_docker"] = len(proc_entries) < 100  # Ограниченное количество процессов
                
            # Проверка устройств
            if os.path.exists("/dev"):
                dev_entries = os.listdir("/dev")
                indicators["devices_limited"] = len(dev_entries) < 50  # Ограниченное количество устройств
                
            # Проверка сетевого namespace
            try:
                result = subprocess.run(["ip", "link"], capture_output=True, text=True)
                indicators["network_namespace"] = result.returncode == 0
            except:
                indicators["network_namespace"] = False
                
        except Exception as e:
            print(f"    [-] Error checking indicators: {e}")
            
        self.detection_results["indicators"] = indicators
        
        # Вывод результатов
        for indicator, value in indicators.items():
            status = "✓" if value else "✗"
            print(f"      {status} {indicator}: {value}")
            
    def analyze_escape_vectors(self):
        """Анализ возможных векторов выхода"""
        print("[+] Analyzing escape vectors...")
        
        vectors = []
        
        # Проверка привилегированного режима
        if self.check_privileged_mode():
            vectors.append({
                "type": "privileged_mode",
                "description": "Container running in privileged mode",
                "severity": "HIGH",
                "exploitation": "Mount host filesystem, access host devices"
            })
            
        # Проверка capabilities
        dangerous_caps = self.check_dangerous_capabilities()
        if dangerous_caps:
            vectors.append({
                "type": "dangerous_capabilities",
                "description": f"Dangerous capabilities: {', '.join(dangerous_caps)}",
                "severity": "MEDIUM",
                "exploitation": "Use capabilities to escape container"
            })
            
        # Проверка монтирования
        mount_vectors = self.check_mount_vectors()
        if mount_vectors:
            vectors.append({
                "type": "mount_escape",
                "description": f"Mount escape vectors: {', '.join(mount_vectors)}",
                "severity": "MEDIUM",
                "exploitation": "Access host filesystem through mounts"
            })
            
        # Проверка сетевых namespace
        if self.check_network_namespace_escape():
            vectors.append({
                "type": "network_namespace",
                "description": "Network namespace escape possible",
                "severity": "LOW",
                "exploitation": "Access host network interfaces"
            })
            
        # Проверка cgroup escape
        if self.check_cgroup_escape():
            vectors.append({
                "type": "cgroup_escape",
                "description": "Cgroup escape possible",
                "severity": "MEDIUM",
                "exploitation": "Modify cgroup configuration"
            })
            
        self.escape_vectors = vectors
        
        # Вывод результатов
        for vector in vectors:
            print(f"    [!] {vector['type'].upper()}: {vector['description']} (Severity: {vector['severity']})")
            
    def check_privileged_mode(self):
        """Проверка привилегированного режима"""
        try:
            # Проверка /dev/disk
            if os.path.exists("/dev/disk"):
                return True
                
            # Проверка /proc/sys
            if os.path.exists("/proc/sys"):
                return True
                
            # Проверка capabilities
            result = subprocess.run(["capsh", "--print"], capture_output=True, text=True)
            if result.returncode == 0 and "cap_sys_admin" in result.stdout:
                return True
                
        except Exception:
            pass
        return False
        
    def check_dangerous_capabilities(self):
        """Проверка опасных capabilities"""
        dangerous = []
        
        try:
            result = subprocess.run(["capsh", "--print"], capture_output=True, text=True)
            if result.returncode == 0:
                dangerous_caps = [
                    "cap_sys_admin", "cap_sys_module", "cap_sys_ptrace",
                    "cap_sys_rawio", "cap_sys_time", "cap_sys_tty_config"
                ]
                
                for cap in dangerous_caps:
                    if cap in result.stdout:
                        dangerous.append(cap)
                        
        except Exception:
            pass
            
        return dangerous
        
    def check_mount_vectors(self):
        """Проверка векторов монтирования"""
        vectors = []
        
        try:
            with open("/proc/mounts", "r") as f:
                mounts = f.readlines()
                
            for mount in mounts:
                parts = mount.split()
                if len(parts) >= 2:
                    source = parts[0]
                    target = parts[1]
                    
                    # Проверка монтирования host директорий
                    if "/var/lib/docker" in source or "/proc" in source:
                        vectors.append(f"{source} -> {target}")
                        
        except Exception:
            pass
            
        return vectors
        
    def check_network_namespace_escape(self):
        """Проверка возможности выхода из сетевого namespace"""
        try:
            # Проверка host network mode
            result = subprocess.run(["ip", "route"], capture_output=True, text=True)
            if result.returncode == 0:
                routes = result.stdout
                if "default" in routes and "eth0" in routes:
                    return True
                    
        except Exception:
            pass
        return False
        
    def check_cgroup_escape(self):
        """Проверка возможности выхода через cgroup"""
        try:
            # Проверка write access к cgroup
            cgroup_paths = ["/sys/fs/cgroup", "/proc/cgroups"]
            for path in cgroup_paths:
                if os.path.exists(path):
                    if os.access(path, os.W_OK):
                        return True
                        
        except Exception:
            pass
        return False
        
    def generate_escape_report(self):
        """Генерация отчета о возможностях выхода"""
        print("\n===============================================")
        print("    Container Escape Analysis Report")
        print("===============================================")
        
        print(f"Container Type: {self.detection_results.get('container_type', 'Unknown')}")
        print(f"Escape Vectors Found: {len(self.escape_vectors)}")
        
        if self.escape_vectors:
            print("\nEscape Vectors:")
            for i, vector in enumerate(self.escape_vectors, 1):
                print(f"{i}. {vector['type'].upper()}")
                print(f"   Description: {vector['description']}")
                print(f"   Severity: {vector['severity']}")
                print(f"   Exploitation: {vector['exploitation']}")
                print()
                
        # Сохранение отчета
        self.save_report()
        
    def save_report(self):
        """Сохранение отчета в файл"""
        report_file = "container_escape_report.json"
        
        report_data = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "author": "@Bengamin_Button",
            "team": "@XillenAdapter",
            "detection_results": self.detection_results,
            "escape_vectors": self.escape_vectors,
            "summary": {
                "total_vectors": len(self.escape_vectors),
                "high_severity": len([v for v in self.escape_vectors if v['severity'] == 'HIGH']),
                "medium_severity": len([v for v in self.escape_vectors if v['severity'] == 'MEDIUM']),
                "low_severity": len([v for v in self.escape_vectors if v['severity'] == 'LOW'])
            }
        }
        
        try:
            with open(report_file, 'w') as f:
                json.dump(report_data, f, indent=2)
            print(f"[+] Report saved to: {report_file}")
        except Exception as e:
            print(f"[-] Error saving report: {e}")
            
    def run_analysis(self):
        """Запуск полного анализа"""
        print("===============================================")
        print("    XILLEN Container Escape")
        print("    Анализ возможностей выхода из контейнеров")
        print("===============================================")
        print("Author: @Bengamin_Button")
        print("Team: @XillenAdapter")
        print()
        
        self.detect_container_environment()
        print()
        
        self.analyze_escape_vectors()
        print()
        
        self.generate_escape_report()

def main():
    """Основная функция"""
    escape = ContainerEscape()
    escape.run_analysis()

if __name__ == "__main__":
    main()
