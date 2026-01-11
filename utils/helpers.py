import cv2
import base64
import numpy as np


def json_to_frame(json_data):
    """
    COnvert JSON DATA to OpenCV frame
    :param json_data: Json Data
    :return:
    """
    try:
        if not json_data or "data" not in json_data:
            return None, "Json To Frame Error: Invalid Json format"

        img_bytes = base64.b64decode(json_data.get('data'))

        # Conversion en image OpenCV
        frame = cv2.imdecode(np.frombuffer(img_bytes, np.uint8), cv2.IMREAD_COLOR)

        return frame
    except Exception as exc:
        return None, f"Json To Frame Error: {exc}"