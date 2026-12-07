import type { AiTrustManifest, DetectedSubprocessor } from './index';

// One catalog for dependency detection and report eligibility. Public reports
// keep package names but intentionally strip file paths and version metadata.
export const AI_SDK_SIGNATURES: ReadonlyArray<{
  pkg: string;
  subprocessor: string;
  publisher: string;
  category: DetectedSubprocessor['category'];
  ecosystem: 'npm' | 'pypi' | 'cargo';
}> = [
  { pkg: 'openai', subprocessor: 'OpenAI', publisher: 'OpenAI', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@ai-sdk/openai', subprocessor: 'OpenAI', publisher: 'OpenAI', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@anthropic-ai/sdk', subprocessor: 'Anthropic', publisher: 'Anthropic', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@ai-sdk/anthropic', subprocessor: 'Anthropic', publisher: 'Anthropic', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'anthropic', subprocessor: 'Anthropic', publisher: 'Anthropic', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: '@google/genai', subprocessor: 'Google Gemini API', publisher: 'Google', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@google/generative-ai', subprocessor: 'Google Gemini API', publisher: 'Google', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@ai-sdk/google', subprocessor: 'Google Gemini API', publisher: 'Google', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@google-cloud/vertexai', subprocessor: 'Google Vertex AI', publisher: 'Google Cloud', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@ai-sdk/vertex', subprocessor: 'Google Vertex AI', publisher: 'Google Cloud', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@aws-sdk/client-bedrock-runtime', subprocessor: 'AWS Bedrock', publisher: 'Amazon Web Services', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@ai-sdk/bedrock', subprocessor: 'AWS Bedrock', publisher: 'Amazon Web Services', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'ai', subprocessor: 'Vercel AI SDK', publisher: 'Vercel', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'langchain', subprocessor: 'LangChain', publisher: 'LangChain', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@langchain/core', subprocessor: 'LangChain', publisher: 'LangChain', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@langchain/openai', subprocessor: 'OpenAI', publisher: 'OpenAI', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'langgraph', subprocessor: 'LangGraph', publisher: 'LangChain', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'llamaindex', subprocessor: 'LlamaIndex', publisher: 'LlamaIndex', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'llama-index', subprocessor: 'LlamaIndex', publisher: 'LlamaIndex', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: '@mistralai/mistralai', subprocessor: 'Mistral AI', publisher: 'Mistral AI', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'mistralai', subprocessor: 'Mistral AI', publisher: 'Mistral AI', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'cohere-ai', subprocessor: 'Cohere', publisher: 'Cohere', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'groq-sdk', subprocessor: 'Groq', publisher: 'Groq', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'ollama', subprocessor: 'Ollama (Local Runtime)', publisher: 'Ollama', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@modelcontextprotocol/sdk', subprocessor: 'MCP TypeScript SDK', publisher: 'Model Context Protocol', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@modelcontextprotocol/server', subprocessor: 'MCP TypeScript SDK', publisher: 'Model Context Protocol', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@modelcontextprotocol/client', subprocessor: 'MCP TypeScript SDK', publisher: 'Model Context Protocol', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: '@modelcontextprotocol/node', subprocessor: 'MCP TypeScript SDK', publisher: 'Model Context Protocol', category: 'llm_provider', ecosystem: 'npm' },
  { pkg: 'crewai', subprocessor: 'CrewAI', publisher: 'CrewAI', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'autogen', subprocessor: 'AutoGen', publisher: 'Microsoft', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'pydantic-ai', subprocessor: 'PydanticAI', publisher: 'Pydantic', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'google-genai', subprocessor: 'Google Gemini API', publisher: 'Google', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'google-cloud-aiplatform', subprocessor: 'Google Vertex AI', publisher: 'Google Cloud', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'litellm', subprocessor: 'LiteLLM', publisher: 'BerriAI', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'langchain-openai', subprocessor: 'OpenAI', publisher: 'OpenAI', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'langchain-anthropic', subprocessor: 'Anthropic', publisher: 'Anthropic', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'langchain-google-genai', subprocessor: 'Google Gemini API', publisher: 'Google', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'cohere', subprocessor: 'Cohere', publisher: 'Cohere', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'groq', subprocessor: 'Groq', publisher: 'Groq', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'together', subprocessor: 'Together AI', publisher: 'Together AI', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'instructor', subprocessor: 'Instructor', publisher: 'Instructor', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'dspy-ai', subprocessor: 'DSPy', publisher: 'Stanford NLP', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'dspy', subprocessor: 'DSPy', publisher: 'Stanford NLP', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'openai-agents', subprocessor: 'OpenAI Agents SDK', publisher: 'OpenAI', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'smolagents', subprocessor: 'Smolagents', publisher: 'Hugging Face', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'mcp', subprocessor: 'MCP SDK', publisher: 'Anthropic', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'fastmcp', subprocessor: 'FastMCP', publisher: 'Prefect', category: 'llm_provider', ecosystem: 'pypi' },
  { pkg: 'async-openai', subprocessor: 'OpenAI', publisher: 'OpenAI', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'openai-api-rs', subprocessor: 'OpenAI', publisher: 'OpenAI', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'rig-core', subprocessor: 'Rig (Rust Agent Framework)', publisher: 'Playgrounds Analytics', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'clust', subprocessor: 'Anthropic', publisher: 'Anthropic', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'anthropic-sdk-rust', subprocessor: 'Anthropic', publisher: 'Anthropic', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'aws-sdk-bedrockruntime', subprocessor: 'AWS Bedrock', publisher: 'Amazon Web Services', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'candle-core', subprocessor: 'Hugging Face Candle', publisher: 'Hugging Face', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'ort', subprocessor: 'ONNX Runtime', publisher: 'Microsoft', category: 'llm_provider', ecosystem: 'cargo' },
  { pkg: 'rmcp', subprocessor: 'Rust MCP SDK (rmcp)', publisher: 'Model Context Protocol', category: 'llm_provider', ecosystem: 'cargo' },
];

const sdkNames = new Set(AI_SDK_SIGNATURES.map(signature => signature.pkg));

/** Scope only. An SDK reference, model or MCP server does not establish deployment. */
export function hasAiEvidence(manifest: AiTrustManifest): boolean {
  return manifest.crxo.mcpServers.length > 0 || manifest.components.some(component =>
    component.type === 'machine-learning-model' ||
    (component.type === 'library' && sdkNames.has(component.name)),
  );
}
