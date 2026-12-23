"""Static analysis inputs. Functions are never invoked."""
import os

def inspect_expression(expression):
    result = eval(expression)
    return result

def run_command(argument):
    os.system(f"echo {argument}")

def safe_examples():
    os.system("echo ready")
    return "eval(expression)"
