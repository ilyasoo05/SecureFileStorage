import mysql.connector

try:
    conn = mysql.connector.connect(
        host="localhost",
        user="root",        
        password="",       
        database="secure_storage"
    )
    if conn.is_connected():
        print("✅ Connection to MySQL successful!")
    conn.close()

except mysql.connector.Error as err:
    print(f"❌ Error: {err}")
