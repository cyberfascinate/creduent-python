"""
Creduent Protocol Framework Integrations

This module provides native integrations for popular AI agent frameworks
including CrewAI, LangGraph, AutoGen, LangChain, LlamaIndex, Semantic Kernel, and Google ADK.
"""

from creduent.integrations.crewai import CreduentVerifyTool
from creduent.integrations.langgraph import verify_agent_node
from creduent.integrations.autogen import CreduentConversableAgent
from creduent.integrations.langchain import CreduentLangChainTool, CreduentLangChainCallbackHandler
from creduent.integrations.llamaindex import create_creduent_llamaindex_tool
from creduent.integrations.semantic_kernel import CreduentSemanticKernelPlugin
from creduent.integrations.google_adk import CreduentGoogleADKPlugin
from creduent.integrations.gateway import (
    GatewayVerifyResult,
    verify_gateway_request,
    create_asgi_gateway_middleware,
)
from creduent.integrations.mcp_marketplace import (
    McpMarketplaceVerifyResult,
    build_mcp_marketplace_metadata,
    verify_mcp_marketplace_server,
)

__all__ = [
    "CreduentVerifyTool",
    "verify_agent_node",
    "CreduentConversableAgent",
    "CreduentLangChainTool",
    "CreduentLangChainCallbackHandler",
    "create_creduent_llamaindex_tool",
    "CreduentSemanticKernelPlugin",
    "CreduentGoogleADKPlugin",
    "GatewayVerifyResult",
    "verify_gateway_request",
    "create_asgi_gateway_middleware",
    "McpMarketplaceVerifyResult",
    "build_mcp_marketplace_metadata",
    "verify_mcp_marketplace_server",
]
