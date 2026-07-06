import requests
import json

url = "https://100137.digidations.cloud/detection_sequence/list"
headers = {
    "Authorization": "dc9e1cd981cecacf199ab476d1f9886e8171f98f9165e06d7b51c36f32be84ca",
    "Content-Type": "application/json"
}
data = {
    "page_number": 50,
    "page_index": 1
}

try:
    response = requests.post(
        url,
        headers=headers,
        json=data,
    )
    
    # 检查HTTP状态码
    if response.status_code == 200:
        # 将响应内容保存为JSON文件
        with open("Detection_scenario_list.json", "w", encoding="utf-8") as f:
            json.dump(response.json(), f, ensure_ascii=False, indent=2)
        print("请求成功，响应已保存到 Detection_scenario_list.json")
    else:
        print(f"请求失败，状态码：{response.status_code}")
        print(f"响应内容：{response.text}")

except requests.exceptions.RequestException as e:
    print(f"请求异常：{str(e)}")
except json.JSONDecodeError:
    print("响应内容不是有效的JSON格式")

