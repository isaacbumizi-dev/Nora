import os
import cv2
import time
import wave
import pyaudio
import threading
from datetime import datetime


class StreamHandler(threading.Thread):
    def __init__(self, storage_paths: dict, logger):
        super().__init__(daemon=True)
        
        self.chunck = 1024
        self.channels = 1
        self.rate = 44100
        self.record_format = pyaudio.paInt16

        # Initialize PyAudio
        self.rec = pyaudio.PyAudio()
        self.audio_stream = self.rec.open(
            format=self.record_format,
            channels=self.channels,
            rate=self.rate,
            output=True,
            frames_per_buffer=self.chunck
        )

        self.audio_frames = [] # Audio recording frames

        # Video recording variables
        self.frame_width = 640
        self.frame_height = 480
        self.video_fps = 30
        self.video_writer = None
        self.is_recording_video = False

        # Circular buffer for audio
        self.audio_buffer = []
        self.max_buffer_size = 50
        self.buffer_lock = threading.Lock()

        # Control variables
        self.current_fps = 0
        self.current_frame = None
        self.frame_lock = threading.Lock()
        self._thread_running = False

        self.logger = logger
        self.storage_path = storage_paths
        self.visual_effect = "normal"
        self.current_stream_handler = "video"

    def run(self) -> None:
        """
        Thread run method
        :return: None
        """
        self._thread_running = True
        
        if self.current_stream_handler == "video":
            self.display_video_loop()
        else:
            self.display_audio_loop()

    def stop(self):
        """
        STop the thread
        :return:
        """
        self._thread_running = False

        # Stop video recording if active
        if self.is_recording_video:
            self.is_recording_video = False
            if self.video_writer:
                self.video_writer.release()
                self.video_writer = None

    def setup_handler(
            self,
            new_handler: str,
            frame_width: int = 640,
            frame_height: int = 480
    ) -> None:
        """
        Switch from one handler to another (audio -> video / video -> audio)
        :param new_handler: new handler type
        :param frame_width: victim camera width resolutuion
        :param frame_height: victim camera height resolution
        :return: None
        """
        self.current_stream_handler = new_handler

        if new_handler == "video":
            self.frame_width = frame_width
            self.frame_height = frame_height

            timestamp = datetime.now().strftime("%d_%m_%Y_%H_%M_%S")
            video_file_name = f"Video_record_{timestamp}.avi"
            video_file_path = os.path.join(self.storage_path['VideoRecord'], video_file_name)

            fourcc = cv2.VideoWriter_fourcc(*'XVID')
            self.video_writer = cv2.VideoWriter(
                video_file_path,
                fourcc,
                self.video_fps,
                (self.frame_width, self.frame_height)
            )

            if not self.video_writer.isOpened():
                self.logger.log(f"@Stream Handler@ Failed to open video writer")
            else:
                self.is_recording_video = True

    def display_audio_loop(self) -> None:
        """
        Audio streaming loop in a separate thread
        :return: None
        """
        self.logger.log("@Stream Handler@ Audio stream thread started")

        try:
            while self._thread_running:
                try:
                    stream_data = None

                    with self.buffer_lock:
                        if len(self.audio_buffer) > 0:
                            stream_data = self.audio_buffer.pop(0)

                    if stream_data:
                        try:
                            self.audio_stream.write(stream_data)
                        except Exception as e:
                            self.logger.log(f"@Stream Handler@ Audio write error: {e}", "ERROR")
                            break
                        else:
                            time.sleep(0.005)

                except Exception as e:
                    self.logger.log(f"@Stream Handler@ Audio loop error: {e}", "ERROR")
                    time.sleep(0.1)

            # Save audio to file
            timestamp = datetime.now().strftime("%d_%m_%Y_%H_%M_%S")
            wave_file_name = f"Audio_record_{timestamp}.wav"
            wave_file_path = os.path.join(self.storage_path['AudioRecord'], wave_file_name)

            output_wave_file = wave.open(wave_file_path, 'wb')
            output_wave_file.setnchannels(self.channels)
            output_wave_file.setsampwidth(self.rec.get_sample_size(self.record_format))
            output_wave_file.setframerate(self.rate)
            output_wave_file.writeframes(b''.join(self.audio_frames))
            output_wave_file.close()

            self.logger.log(
                f"\nRecord saved at:\n \t-> File: {wave_file_name}\n \t-> Storage: {os.path.dirname(wave_file_path)}\n")

        except Exception as exc:
            self.logger.log(f"@Stream Handler@ Fatal audio thread error: {exc}", "ERROR")

        finally:
            try:
                self.audio_buffer.clear()
                if self.audio_stream:
                    self.audio_stream.stop_stream()
                    self.audio_stream.close()
                if self.rec:
                    self.rec.terminate()
            except Exception as e:
                self.logger.log(f"@Stream Handler@ Audio cleanup error: {e}", "ERROR")

            self.logger.log(f"@Stream Handler@ Audio thread terminated", end_with_newline=False)

    def update_stream(self, stream) -> None:
        """
        Update audio stream to play
        :param stream: AUdio stream
        :return: None
        """
        if not stream and not self._thread_running:
            return

        with self.buffer_lock:
            # Limit buffer size  to avoid delay
            if len(self.audio_buffer) >= self.max_buffer_size:
                remove_count = len(self.audio_buffer) - self.max_buffer_size + (self.max_buffer_size // 4)
                self.audio_buffer = self.audio_buffer[remove_count:]
                self.logger.log("@Stream Handler@ Audio buffer overflow, triming...", "WARNING", end_with_newline=True)

            self.audio_buffer.append(stream)
            self.audio_frames.append(stream)

    def display_video_loop(self) -> None:
        """
        Video stream display loop in a separate thread
        :return: None
        """
        self.logger.log("@Stream Handler@ Video stream display thread started")
        window_created = False

        try:
            while self._thread_running:
                try:
                    with self.frame_lock:
                        frame = self.current_frame

                    if frame is not None:
                        # Apply visual effects
                        frame = frame.copy()

                        if self.visual_effect == "night-vision":
                            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                            colored = cv2.applyColorMap(gray, cv2.COLORMAP_JET)
                            frame = cv2.addWeighted(frame, 0.3, colored, 0.7, 0)

                        elif self.visual_effect == "thermal":
                            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                            frame = cv2.applyColorMap(gray, cv2.COLORMAP_HOT)

                        elif self.visual_effect == "xray":
                            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                            inverted = cv2.bitwise_not(gray)
                            frame = cv2.cvtColor(inverted, cv2.COLOR_GRAY2BGR)


                        # Create window if necessary
                        window_name = f"Camera Live"
                        if not window_created:
                            cv2.namedWindow(window_name, cv2.WINDOW_NORMAL)
                            cv2.resizeWindow(window_name, 800, 600)
                            cv2.moveWindow(window_name, 100, 100)

                            cv2.setWindowProperty(window_name, cv2.WND_PROP_AUTOSIZE, cv2.WINDOW_NORMAL)
                            cv2.setWindowProperty(window_name, cv2.WND_PROP_ASPECT_RATIO, cv2.WINDOW_FREERATIO)

                            cv2.setWindowProperty(window_name, cv2.WND_PROP_TOPMOST,1)  # Keep window always on top

                            window_created = True

                        cv2.imshow(window_name, frame)

                        key = cv2.waitKey(1) & 0xFF
                        if key == ord('q'):
                            break
                        elif key == ord('n'):
                            self.visual_effect = "night-vision"
                        elif key == ord('t'):
                            self.visual_effect = "thermal"
                        elif key == ord('x'):
                            self.visual_effect = "xray"
                        elif key == ord('r'):
                            self.visual_effect = "normal"

                    else:
                        time.sleep(0.01)


                except Exception as exc:
                    self.logger.log(f"@Stream Handler@ Video display error: {exc}", "ERROR")
                    time.sleep(0.1)

        except Exception as exc:
            self.logger.log(f"@Stream Handler@ Fatal video display error: {exc}", "ERROR")
        finally:
            try:
                self.is_recording_video = False
                if self.video_writer:
                    self.video_writer.release()
                    self.video_writer = None

                cv2.destroyAllWindows()
                cv2.waitKey(1)
                time.sleep(0.1)
                cv2.destroyAllWindows()
            except Exception as e:
                self.logger.log(f"@Stream Handler@ Video cleanup error: {e}", "ERROR")

            self.logger.log(f"@Stream Handler@ Video display thread terminated", end_with_newline=False)

    def update_frame(self, frame, fps) -> None:
        """
        Update frame to display
        :param frame: Frame to display
        :param fps: Frame FPS
        :return: None
        """
        if frame is None:
            return


        h, w = frame.shape[:2]
        sidebar_width = 200

        fps_text = f"FPS: {fps:.1f}"
        fps_width = cv2.getTextSize(fps_text, cv2.FONT_HERSHEY_SIMPLEX, 0.7, 1)[0][0]
        cv2.putText(
            frame, fps_text,
            (frame.shape[1] - fps_width - 20, 30),
            cv2.FONT_HERSHEY_DUPLEX,
            0.6,
            (0, 235, 0),
            1
        )

        timestamp = datetime.now().strftime("%d-%m-%Y - %H:%M:%S")
        cv2.putText(
            frame, timestamp,
            (w - sidebar_width + 10, frame.shape[0] - 10),
            cv2.FONT_HERSHEY_PLAIN,
            0.9,
            (220, 220, 220),
            1
        )

        instruction_items = [
            "[ n ] Night vision",
            "[ t ] Thermal vision",
            "[ x ] Xray vision",
            "[ r ] Normal vision",
            "[ q ] Quit"
        ]

        for i, item in enumerate(instruction_items):
            y_pos = 60 + i * 30
            cv2.putText(
                frame, item,
                (w - sidebar_width + 50, y_pos),
                cv2.FONT_HERSHEY_PLAIN,
                0.8,
                (220, 220, 220),
                1
            )

            # Separation line betwee items
            if i < len(instruction_items) - 1:
                cv2.line(
                    frame,
                    (w - sidebar_width + 48, y_pos +15),
                    (w - 5, y_pos + 15),
                    (220, 220, 220),
                    1
                )


        with self.frame_lock:
            self.current_frame = frame
            self.current_fps = fps

            # Record frame if recording is active
            if self.is_recording_video and self.video_writer:
                # Resize frame if needed
                if frame.shape[1] != self.frame_width or frame.shape[0] != self.frame_height:
                    frame = cv2.resize(frame, (self.frame_width, self.frame_height))

                self.video_writer.write(frame)

