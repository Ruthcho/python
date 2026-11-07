from pathlib import Path
def menu():
    print("ליצירת תיקייה הקש 1")
    print("למחיקת תיקיה ריקה הקש 2")
    print("ליצירת קובץ הקש 3")
    print("לכתיבת תוכן לקובץ הקש 4")
    print("לקבלת רשימת התיקיות והבצים בתיקייה 5")
    print("להצגת נתיב התיקיה 6")
    print("למחיקת קןבץ הקש 7")
    select= input()
    route = input("enter the route with the dir or file that you want to use (remove,write,create): ")
    path_r = Path(route)
    if select == "1":
        path_r.mkdir(parents=True, exist_ok=True)
    if select == "2":
        path_r.rmdir()
    if select == "3":
        path_r.touch()
    if select == "4":
        with path_r.open("a",encoding="utf-8") as f:
            f.write(input("enter the text: "))
    if select == "5":
        for item in path_r.iterdir():
            if item.is_file():
                print(f"קובץ: {item.name}")
            elif item.is_dir():
                print(f"תיקייה: {item.name}")

    if select == "6":
        path_r.cwd()
    if select == "7":
        path_r.unlink()
menu()