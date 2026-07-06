import json

uuid_list = []

try:
    # 读取本地保存的JSON文件
    with open("Validation_rules_list.json", "r", encoding="utf-8") as f:
        response_data = json.load(f)

    # 通用遍历方法（适配多种数据结构）
    def extract_uuids(data):
        if isinstance(data, dict):
            for key, value in data.items():
                if key == "uuid" and isinstance(value, str):
                    uuid_list.append(value)
                else:
                    extract_uuids(value)
        elif isinstance(data, list):
            for item in data:
                extract_uuids(item)

    extract_uuids(response_data)

    # 输出结果
    print(f"共找到 {len(uuid_list)} 个UUID：")
    print(uuid_list)
    
    # 可选：将列表保存为新文件
    with open("Validation_rules_uuid_list.json", "w") as f:
        json.dump(uuid_list, f, indent=2)

except FileNotFoundError:
    print("错误：Validation_list.json 文件不存在，请先运行请求脚本")
except json.JSONDecodeError:
    print("错误：文件内容不是有效的JSON格式")
except Exception as e:
    print(f"未知错误：{str(e)}")