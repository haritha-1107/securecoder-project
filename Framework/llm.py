from google.ai.generativelanguage_v1beta import HarmCategory
from google.generativeai.types import HarmBlockThreshold
from langchain_ollama import OllamaLLM
from langchain_openai import ChatOpenAI
from langchain_core.language_models import BaseChatModel
from langchain_google_genai import ChatGoogleGenerativeAI, GoogleGenerativeAIEmbeddings
from dotenv import load_dotenv
from typing import List

load_dotenv()

def get_gpt35() -> ChatOpenAI:

    return ChatOpenAI(model="gpt-3.5-turbo", temperature=0)

def get_gemini_pro_15() -> BaseChatModel:
    return ChatGoogleGenerativeAI(model="gemini-1.5-pro-latest",
                                  temperature=0,
                                  convert_system_message_to_human=True,
                                  transport="rest",
                                  safety_settings={
                                      HarmCategory.HARM_CATEGORY_HATE_SPEECH: HarmBlockThreshold.BLOCK_NONE,
                                      HarmCategory.HARM_CATEGORY_HARASSMENT: HarmBlockThreshold.BLOCK_NONE,
                                      HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT: HarmBlockThreshold.BLOCK_NONE,
                                      HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT: HarmBlockThreshold.BLOCK_NONE,

                                  }
                                  )


def get_gemini_pro() -> BaseChatModel:
    return ChatGoogleGenerativeAI(model="gemini-pro",
                                  temperature=0,
                                  convert_system_message_to_human=True,
                                  transport="rest",
                                  safety_settings={
                                      HarmCategory.HARM_CATEGORY_HATE_SPEECH: HarmBlockThreshold.BLOCK_NONE,
                                      HarmCategory.HARM_CATEGORY_HARASSMENT: HarmBlockThreshold.BLOCK_NONE,
                                      HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT: HarmBlockThreshold.BLOCK_NONE,
                                      HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT: HarmBlockThreshold.BLOCK_NONE,

                                  })


def get_gemini_embedding():
    return GoogleGenerativeAIEmbeddings(model="models/embedding-001",
                                        transport="rest")


class OLLModelBuilder(object):

    def __init__(self, llm_models: List[str]):
        super(OLLModelBuilder, self).__init__()
        self._model_name = ''
        self.llm_models = llm_models

    @property
    def get_model(self) -> OllamaLLM:
        """
        >>> from llm import OLLModelBuilder
        >>> LLM = OLLModelBuilder()
        >>> LLM.get_model = 'llama2'
        >>> LLM.get_model

        :return: Ollama Model

        """
        # model checkOut
        assert len(self.llm_models) >= 0 and self._model_name
        return OllamaLLM(model=self._model_name)

    @get_model.setter
    def get_model(self, model_name: str):
        print(model_name)
        self._model_name = model_name


