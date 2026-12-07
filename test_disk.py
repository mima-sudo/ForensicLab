from modules.disk_analysis import analyze_disk_image

result = analyze_disk_image("test_image.img")

print("\n========== ANALYSIS STATUS ==========")
print(result["État de l'analyse"])

print("\n========== STATISTICS ==========")
print(result["Statistiques"])

print("\n========== DELETED FILES ==========")
for item in result["Fichiers supprimés"]:
    print(item)

print("\n========== ALL FILES ==========")
for item in result["Fichiers"]:
    print(item)

print("\n========== DIAGNOSTICS ==========")
for item in result["Diagnostic"]:
    print(item)