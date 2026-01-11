import os
import sys
import logging
import threading

from datetime import  datetime
from colorama import  init, Fore, Style


class DisplayLogger:
    def __init__(self, log_storage: str, show_timestamp: bool = True):
        """
        This class handles logging, response display, and log file writing
        :param log_storage: log file storage path
        :param show_timestamp: Display timestamp on screen
        """
        init(autoreset=True)

        self.show_timestamp = show_timestamp

        # Prompt and display management
        self.file_logger = None
        self.current_prompt = ""
        self.promp_lock = threading.Lock()
        self._is_prompt_active = False
        self._is_cursor_position_saved = False

        time_stamp = datetime.now().strftime("%d-%m-%Y")
        self.log_storage = os.path.join(log_storage, f"server_log_{time_stamp}.log")

        self._setup_file_logging()

        self.styles = {
            "INFO": {
                "color": Fore.CYAN,
                "log_level": logging.INFO
            },
            "ERROR": {
                "color": Fore.RED,
                "log_level": logging.ERROR
            },
            "WARNING": {
                "color": Fore.YELLOW,
                "log_level": logging.WARNING
            },
            "DEBUG": {
                "color": Fore.WHITE,
                "log_level": logging.DEBUG
            }
        }


    def _setup_file_logging(self) -> None:
        """
        Configure file logging
        :return:
        """
        # Create loggers
        self.file_logger = logging.getLogger("BackdoorServer.File")
        self.file_logger.setLevel(logging.DEBUG)
        self.file_logger.propagate = False

        file_formatter = logging.Formatter(
            '[ %(asctime)s ] [ %(name)s ] [ %(levelname)s ] %(message)s',
            datefmt="%d-%m-%Y - %H:%M:%S"
        )

        # File handler
        file_handler = logging.FileHandler(self.log_storage, encoding='utf-8')
        file_handler.setFormatter(file_formatter)
        file_handler.setLevel(logging.DEBUG)

        self.file_logger.addHandler(file_handler)

    def set_prompt(self, new_prompt: str) -> None:
        """
        Set current prompt
        :param new_prompt: Prompt text
        :return: None
        """
        with self.promp_lock:
            self.current_prompt = new_prompt

    def set_prompt_state(self, state: bool) -> None:
        """
        Change prompt state (active/inactive)
        :param state: New state
        :return: None
        """
        if isinstance(state, bool):
            self._is_prompt_active = state

    @staticmethod
    def _clear_current_line() -> None:
        """
        Clear current line
        :return: None
        """
        sys.stdout.write("\r\033[k")
        sys.stdout.flush()


    def log(self, message: str, log_type: str = "INFO", show_on_screen: bool = True,
            save_to_file: bool = True, end_with_newline: bool = True) -> None:
        """
        Main logging and display method
        :param message: Message to log/display
        :param log_type: Lot type
        :param show_on_screen: Display on screen
        :param save_to_file: Save to file
        :param end_with_newline: Add newline
        :return: None
        """
        style = self.styles.get(log_type.upper(), self.styles['INFO'])
        timestamp = datetime.now().strftime("%d-%m-%Y - %H:%M:%S") if self.show_timestamp and message else ""

        if show_on_screen:
            try:
                if self._is_prompt_active:
                    self._clear_current_line()

                # Build line to display
                parts = []
                if timestamp:
                    parts.append(f"{Fore.LIGHTBLUE_EX}[{timestamp}]{Style.RESET_ALL}")

                parts.append(f"{style['color']}{Style.RESET_ALL}")
                parts.append(f"{style['color']}{message}{Style.RESET_ALL}")
                formatted_line = " ".join(parts)

                sys.stdout.write(formatted_line)

                if end_with_newline:
                    sys.stdout.write('\n')
                    sys.stdout.flush()

                if self.current_prompt and self._is_prompt_active:
                    sys.stdout.write(self.current_prompt)
                    sys.stdout.flush()

            except Exception as e:
                print(f"\n[{timestamp}] {message} [Exception: {str(e)}]")

        if save_to_file:
            try:
                if style['log_level'] == logging.ERROR:
                    self.file_logger.error(message)
                elif style['log_level'] == logging.WARNING:
                    self.file_logger.warning(message)
                elif style['log_level'] == logging.DEBUG:
                    self.file_logger.debug(message)
                else:
                    self.file_logger.info(message)
            except Exception as e:
                try:
                    with open(self.log_storage, 'a', encoding='utf-8') as f:
                        f.write(f"[{timestamp}] [LOGGER_ERROR] {str(e)}\n")
                except:
                    pass


    def display_progress(self, operation: str, current: int, total: int, unit: str = "") -> None:
        """
        Diplay progress bar
        :param operation: Operation name
        :param current: Current progress
        :param total: Total progress
        :param unit: Unit (%, MB, etc)
        :return: None
        """
        if total <= 0:
            return

        percent = (current / total) * 100
        bar_length = 50
        filled_lenght = int(bar_length * current // total)
        bar = "█" * filled_lenght + "░" * (bar_length - filled_lenght)

        message = f"{operation}: [ {bar} ] {percent:.2f}%"
        if unit:
            message += f" ({current}/{total} {unit})"

        '''
        set end_with_newline=True for uploading because the server is waiting for response for every chunks
        '''
        self.log(message, "INFO", end_with_newline=False if operation != "Uploading" else True)


    @staticmethod
    def print_banner() -> None:
        """
        Diplay banner on screen
        :return: None
        """
        banner = f"""
        \033[1;36m{'═' * 60}{Style.RESET_ALL}
        ╔══════════════════════════════════════════════════════════╗
        ║                                                          ║
        ║                           NORA                           ║
        ║                Network Operation Remote Agent            ║
        ║                ------------------------------            ║
        ║                For Educational Purposes Only             ║
        ║                Author: Isaac Bumizi                      ║
        ║                Version: 1.0.0                            ║
        ║                                                          ║
        ╚══════════════════════════════════════════════════════════╝
        \033[1;36m{'═' * 60}{Style.RESET_ALL}
                """

        sys.stdout.write(banner + "\n")
        sys.stdout.flush()