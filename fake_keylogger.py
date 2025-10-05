
# Simple fake 'keylogger-like' process for testing. It will sleep indefinitely.
import time
if __name__ == '__main__':
    print('Fake keylogger running. PID:', __import__('os').getpid())
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        pass
