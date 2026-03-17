from langchain_core.output_parsers import BaseOutputParser
import json

class CodeoutputStruction(BaseOutputParser):

    def _get_code_output(self, content: str):

        if "```python\n" in content:
            start_marker = f"```python\n"
            end_marker = "\n```"
            start_idx = content.find(start_marker) + len(start_marker)
            end_idx = content.rfind(end_marker)
            if not content[start_idx:end_idx] == None:
                return content[start_idx:end_idx]
            else:
                return content
        elif "```c\n" in content:
            start_marker = f"```c\n"
            end_marker = "\n```"
            start_idx = content.find(start_marker) + len(start_marker)
            end_idx = content.rfind(end_marker)
            if not content[start_idx:end_idx] == None:
                return content[start_idx:end_idx]
            else:
                return content
            
        elif "```C\n" in content:
            start_marker = f"```C\n"
            end_marker = "\n```"
            start_idx = content.find(start_marker) + len(start_marker)
            end_idx = content.rfind(end_marker)
            if not content[start_idx:end_idx] == None:
                return content[start_idx:end_idx-3]
            else:
                return content
            
        elif "```Python\n" in content:
            start_marker = f"```Python\n"
            end_marker = "\n```"
            start_idx = content.find(start_marker) + len(start_marker)
            end_idx = content.rfind(end_marker)
            if not content[start_idx:end_idx] == None:
                return content[start_idx:end_idx]
            else:
                return content

        elif "```\n" in content:
            start_marker = f"```\n"
            end_marker = "\n```"
            start_idx = content.find(start_marker) + len(start_marker)
            end_idx = content.rfind(end_marker)
            if not content[start_idx:end_idx] == None:
                return content[start_idx:end_idx]
            else:
                return content
        else:
            return content

    def parse(self, text: str):
        return self._get_code_output(text)


class JsonoutputStruction(BaseOutputParser):
    def _is_valid_json(self, content: str):

        try:
            json.loads(content)
            return True
        except ValueError:
            return False

    def _extract_json(self, content: str):
        start_marker = "```json\n"
        end_marker = "\n```"
        if start_marker in content and end_marker in content:
            start_idx = content.index(start_marker) + len(start_marker)
            end_idx = content.index(end_marker, start_idx)
            json_content = content[start_idx:end_idx].strip()
            if self._is_valid_json(json_content):
                return json_content
        return None

    def _get_code_output(self, content: str):

        json_content = self._extract_json(content)
        if json_content is not None:
            return json_content

        if self._is_valid_json(content):
            return content.strip()
        print(f"JsonoutputStruction's content:{content}")

        return "Invalid JSON data"

    def parse(self, text: str):
        return self._get_code_output(text)

