import json
with open("Validation_rules_uuid_list.json", "r", encoding="utf-8") as f:
    uuid_list = json.load(f)

# #读取fail.txt文件
# with open("fail.txt", "r") as file:
#     # 直接通过 splitlines() 分割行并自动去除换行符
#     uuid_list = file.read().splitlines()
# print(len(uuid_list)) 

import requests

def save_vid_files():
    api_url = "https://100137.digidations.cloud/action/info"
    headers = {
    "Authorization": "dc9e1cd981cecacf199ab476d1f9886e8171f98f9165e06d7b51c36f32be84ca",
    "Content-Type": "application/json"
}
    for uuid in uuid_list:
        payload = {"id": uuid}

        try:
            # 发送POST请求
            response = requests.post(api_url, json=payload,headers=headers)
            response.raise_for_status()  # 自动处理HTTP错误

            # 解析JSON响应
            json_data = response.json()
            # print(json_data)
            # 验证vid是否存在
            if "vid" not in json_data["data"]:
                print(f"未找到vid字段，跳过UUID: {uuid}")
                continue

            vid = json_data["data"]["vid"]
            # print(vid)
            # 构造文件名并保存
            filename = f"./Validation_rules/{vid}.json"
            with open(filename, "w", encoding="utf-8") as f:
                f.write(response.text)
            print(f"成功保存: {filename} (来自UUID: {uuid})")

        except requests.exceptions.RequestException as e:
            print(f"请求失败 [UUID: {uuid}]: {str(e)}\n")
            with open("fail.txt", "a", encoding="utf-8") as f:
                f.write(f"{uuid}\n")
        except ValueError:
            print(f"JSON解析失败 [UUID: {uuid}]\n")
            with open("fail.txt", "a", encoding="utf-8") as f:
                f.write(f"{uuid}\n")
        except Exception as e:
            print(f"未知错误 [UUID: {uuid}]: {str(e)}\n")
            with open("fail.txt", "a", encoding="utf-8") as f:
                f.write(f"{uuid}\n")


save_vid_files()

