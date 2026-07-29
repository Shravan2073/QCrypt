# main_launcher.py
import subprocess, time

processes = []
processes.append(subprocess.Popen(["python", "server.py"]))
time.sleep(1)

# processes.append(subprocess.Popen(["python", "eve_tamper.py"]))
# time.sleep(1)

processes.append(subprocess.Popen(["python", "client.py"]))

for p in processes:
    p.wait()
