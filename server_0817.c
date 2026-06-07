#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <signal.h>
#include <openssl/sha.h>

#define PORT 50817
#define SID "6108"
#define REGNO "IT24610817"
#define BASE "/srv/ie2102/"REGNO
#define LOG "server_"REGNO".log"
#define PAYLOAD 4096
#define BACKLOG 10

FILE *log_fp=NULL;

//writelog function 
void write_log(const char *client_ip, int client_port, const char *username, const char *message){
	if(log_fp ==NULL) return;

	time_t now= time(NULL);
	char timestamp[32];
	strftime(timestamp, sizeof(timestamp),"%Y-%m-%d %H:%M:%S", localtime(&now));
	fprintf(log_fp,"[%s] %s:%d PID:%d  USER:%s  %s\n",timestamp,client_ip,client_port,getpid(),username,message);

	fflush(log_fp);
}
//sigchld signal handler 
void sigchld_handler(int signo){
	(void)signo;
	while(waitpid(-1,NULL,WNOHANG)>0){}
}

//setup sigchld handler 
void setup_signal_handler(){
	struct sigaction sa;

	sa.sa_handler =sigchld_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags =SA_RESTART;

	if(sigaction(SIGCHLD,&sa,NULL)==-1){
		perror("sigaction failed");
		exit(1);
	}
	printf("[SERVER] SIGCHLD handler registered\n");
}
//create a base directory 
void base_directory(){
	if(mkdir("/srv/ie2102",0755)==-1){
		if(errno !=EEXIST){
			perror("Failed to create /srv/ie2102");
			exit(1);
		}
	}

	if(mkdir(BASE,0755)==-1){
		if(errno !=EEXIST){
			perror("Failed to create base path");
			exit(1);
		}
	}
	printf("[SERVER] Data directory Success :%s\n",BASE);
	write_log("0.0.0.0",0,"System","Base Directory Initialized");
}

//validate user 
int validate_user(const char *username){
	int len=strlen(username);

	if(len<3 || len>20){
		return 0;
	}
	for(int i=0;i<len;i++){
		if(!isalnum((unsigned char)username[i])){
			return 0;
		}
	}
	return 1;
}

//check user existence
int user_exist(const char *username){
	char  dirpath[512];

	snprintf(dirpath, sizeof(dirpath),"%s/%s",BASE,username);

	struct stat st;
	if(stat(dirpath,&st)==0 && S_ISDIR(st.st_mode)){
		return 1;
	}
	return 0;
}
//generate salt
void generate_salt(char *salt, int length){
	const char charset[]="abcdefghijklmopqrstuvwxyz""ABCDEFGHIJKLMNOPQRSTUVWXYZ""0123456789";
	srand((unsigned int )(time(NULL) ^ getpid()));

	for(int i=0; i<length -1; i++){
		int index=rand() % (int)(sizeof(charset) -1);
		salt[i] =charset[index];
	}
	salt[length -1]='\0';
}

//hash password
void hash_password(const char *salt, const char *password, char *hash_out){
	char combined[512];
	snprintf(combined,sizeof(combined),"%s%s",salt,password);
	unsigned char hash[SHA256_DIGEST_LENGTH];

	SHA256((unsigned char *)combined,strlen(combined),hash);

	for(int i=0;i< SHA256_DIGEST_LENGTH;i++){
		sprintf(hash_out+(i*2),"%02x",hash[i]);
	}
	hash_out[64]='\0';
}
//register user
int save_user(const char*username, const char *password){
	if(!validate_user(username)){
		return -4;
	}
	if(user_exist(username)){
		return -1;
	}

	char dirpath[512];
	snprintf(dirpath, sizeof(dirpath),"%s/%s",BASE,username);

	if(mkdir(dirpath,0755)==-1){
		return -2;
	}
	char salt[17];
	generate_salt(salt,sizeof(salt));

	char hash[65];
	hash_password(salt, password, hash);

	char filepath[600];
	snprintf(filepath, sizeof(filepath), "%s/password",dirpath);

	FILE *f= fopen(filepath,"w");
	if(f==NULL){
		return -3;
	}
	fprintf(f,"%s:%s:%s\n",username,salt,hash);
	fclose(f);
	return 0;
}
//verify  user
int verify_user(const char *username,const char *password){
	if(!user_exist(username)){
		return -1;
	}

	char filepath[1024];
	snprintf(filepath,sizeof(filepath),"%s/%s/password",BASE,username);
	FILE *f=fopen(filepath,"r");
	if(f==NULL){
		return -3;
	}

	char stored_user[64];
	char stored_salt[32];
	char stored_hash[65];

	if(fscanf(f,"%65[^:]:%31[^:]:%64s",stored_user,stored_salt, stored_hash) !=3){
		fclose(f);
		return -3;
	}
	fclose(f);

	char computed_hash[65];
	hash_password(stored_salt, password, computed_hash);

	if(strcmp(computed_hash,stored_hash)==0){
		return 0;
	}
	return -2;
}


//sessions
typedef struct{
	char username[64];
	char token[65];
	int is_logged_in;
	time_t last_activity;
	char client_ip[INET_ADDRSTRLEN];
	int client_port;
}Session;

//ratelimit
typedef struct {
	int request_count;
	time_t window_start;
	int failed_logins;
	time_t lockout_time;
	int is_locked;
}RateLimit;

#define RATE_MAX 10
#define RATE_LIMIT_WINDOW 60
#define MAX_FAILED_LOGINS 5
#define LOCKOUT_DURATION 300
#define TOKEN_EXPIRY 300



//generate token
void generate_token(char *token){
	const char charset[]="abcdefghigklmnopqrstuvwxyz""ABCDEFGHIJKLMNOPQRSTUVWXYZ""0123456789";
	srand((unsigned int)(time(NULL) ^ getpid()));

	for(int i=0; i<64;i++){
		int index = rand() % (int)(sizeof(charset)-1);
		token[i]=charset[index];
	}
	token[64]='\0';
}
//token expired or not
int is_token_expired(Session *session){
	if(!session->is_logged_in){
		return 1;
	}
	time_t now =time(NULL);
	if((now - session->last_activity) >TOKEN_EXPIRY){
		return 1;
	}
	return 0;
}
//check too many client req and reject if exceeded
int check_rate_limit(RateLimit *rl){
	time_t now=time(NULL);
	if((now - rl->window_start) > RATE_LIMIT_WINDOW){
		rl->request_count=0;
		rl->window_start=now;
	}
	rl->request_count++;
	if(rl->request_count > RATE_MAX){
		return 0;
	}
	return 1;
}
//check if the client locked with failed attempts 
int check_lockout(RateLimit *rl){
	if(!rl->is_locked){
		return 0;
	}
	time_t now=time(NULL);
	if((now - rl->lockout_time) > LOCKOUT_DURATION){
		rl->is_locked=0;
		rl->failed_logins=0;
		rl->lockout_time=0;
		return 0;
	}
	return 1;
}

//record failed logins
void record_failed_login(RateLimit *rl){
	rl->failed_logins++;
	if(rl->failed_logins >= MAX_FAILED_LOGINS){
		rl->is_locked =1;
		rl->lockout_time=time(NULL);
		printf("[SECURITY] CLient locked out after %d failed attempts\n",rl->failed_logins);
	}
}
//send response to the client 
void send_response(int client_fd, const char *status, int code, const char *message){
	char response[512];
	snprintf(response,sizeof(response),"%s %d SID:%s %s\n",status,code,SID,message);
	send(client_fd,response, strlen(response), 0);
}
//read the LEN(headerline) and read untill\n or buffer full
int recv_line(int client_fd, char *buf, int maxlen){
	int total=0;
	char c;

	while(total<maxlen-1){
		int n=recv(client_fd, &c,1,0);
		if(n==0)return 0;/*cient disconnected*/
		if(n<0)return -1;/*error*/

		buf[total++]=c;
		if(c=='\n')break;
	}
	buf[total]='\0';
	return total;
}

//read n bytes from buffer  & partial recv() handler 
int recv_exact(int client_fd, char *buf, int n){
	int total=0;
	while(total<n){
		int received=recv(client_fd,buf+total,n-total,0);
		if(received==0)return 0;//disconnected
		if(received<0)return -1;
		total+=received;
	}
	buf[total]='\0';
	return total;
}

//read lable message from client 
int read_framed_message(int client_fd, char *payload_buf,int buf_size){
	char header[64];
	int n = recv_line(client_fd, header, sizeof(header));
	if(n==0)return 0;
	if(n<0)return -1;
	header[strcspn(header, "\r\n")]='\0';
	if(strncmp(header,"LEN:",4)!=0){
		send_response(client_fd,"ERR",400,"Invalid Frame Header");
		return -1;
	}
	int payload_len=atoi(header+4);
	if(payload_len<=0){
		send_response(client_fd,"ERR",400,"Invalid Length Value");
		return -1;
	}

	if(payload_len >PAYLOAD){
		send_response(client_fd,"ERR",413,"Payload too large max 4096");
		return -1;
	}
	if(payload_len>=buf_size){
		send_response(client_fd,"ERR",413,"Payload too large for buffer");
		return -1;
	}
	n=recv_exact(client_fd,payload_buf, payload_len);
	if(n==0)return 0;
	if(n<0)return 1;

	return payload_len;
}
//register command
void cmd_register(int client_fd, const char *payload, Session *session){
	char username[64];
	char password[64];

	if(sscanf(payload,"REGISTER %63s %63s", username,password)!=2){
		send_response(client_fd,"ERR",400,"Usage: REGISTER username password");
		write_log(session->client_ip,session->client_port,"unknown","REGISTER failed: Bad format");
		return;
	}
	int result=save_user(username,password);
	if(result==0){
		send_response(client_fd,"OK",201,"Registration Successfull");
		write_log(session->client_ip, session->client_port, username, "REGISTER success");
	}else if(result==-1){
		send_response(client_fd,"ERR",409,"Username already taken");
		write_log(session->client_ip, session->client_port, username, "REGISTER failed: user exist");
	}else if(result==-4){
		send_response(client_fd,"ERR",400,"Invalid username alphanumeric only 3-20 chars");
		write_log(session->client_ip, session->client_port, username,"REGISTER failed: invalid username");
	}else {
		send_response(client_fd,"ERR",500,"Server error during registration");
		write_log(session->client_ip, session->client_port, username, "REGISTER failed: server error");
	}
}
//login command
void cmd_login(int client_fd, const char *payload, Session *session, RateLimit *rl){
	if(session->is_logged_in){
		send_response(client_fd,"ERR",400,"Already logged in use LOGOUT first");
		return;
	}
	if(check_lockout(rl)){
		send_response(client_fd,"ERR",429,"Account locked too many failed attempts");
		write_log(session->client_ip, session->client_port,"unknown","LOGIN blocked: lockout active");
		return;
	}

	char username[64];
	char password[64];

	if(sscanf(payload,"LOGIN %63s %63s", username, password)!=2){
		send_response(client_fd,"ERR",400,"Usage: LOGIN username password");
		return;
	}

	int result=verify_user(username, password);
	if(result==0){
		//login success
		rl->failed_logins=0;
		rl->is_locked=0;
		//store username in session
		strncpy(session->username, username, sizeof(session->username)-1);
		//generate token 
		generate_token(session->token);

		session->is_logged_in=1;
		session->last_activity=time(NULL);

		//send token to client
		char msg[128];
		snprintf(msg, sizeof(msg), "Login successfull TOKEN:%s",session->token);
		send_response(client_fd,"OK",200,msg);
		write_log(session->client_ip, session->client_port, username, "LOGIN success");
	}else if(result ==-1){
		send_response(client_fd,"ERR",404,"User not found");
		record_failed_login(rl);
		write_log(session->client_ip, session->client_port, username, "LOGIN failed: user not found");
	}else if(result ==-2){
		send_response(client_fd,"ERR",401,"Wrong password");
		record_failed_login(rl);
		write_log(session->client_ip, session->client_port, username, "LOGIN failed server error");
	}
}
//cmd logout 
void cmd_logout(int client_fd, Session *session){
	if(!session->is_logged_in){
		send_response(client_fd, "ERR",400,"Not logged in");
		return;
	}
	//clear data
	memset(session->username, 0, sizeof(session->username));
	memset(session->token, 0, sizeof(session->token));
	session->is_logged_in=0;
	session->last_activity=0;

	send_response(client_fd, "OK",200,"Logged out successfully");
}

//cmd whoami return current logged username

void cmd_whoami(int client_fd, Session *session){
//token expired? clear session
	if(!session->is_logged_in){
		session->is_logged_in=0;
		memset(session->token,0,sizeof(session->token));
		send_response(client_fd,"ERR",401,"Session expired please login again");
		write_log(session->client_ip, session->client_port, session->username, "Session expired");
		return;
	}
	session->last_activity=time(NULL);
	char msg[128];
	snprintf(msg,sizeof(msg),"You are logged in as :%s",session->username);
	send_response(client_fd,"OK",200,msg);
	write_log(session->client_ip, session->client_port, session->username,"WHOAMI command");
}

//handle client 
void handle_client(int client_fd, struct sockaddr_in client_addr){
	Session session;
	memset(&session,0,sizeof(session));

	inet_ntop(AF_INET, &client_addr.sin_addr, session.client_ip,sizeof(session.client_ip));
	session.client_port=ntohs(client_addr.sin_port);

	RateLimit rl;
	memset(&rl,0,sizeof(rl));
	rl.window_start=time(NULL);

	char welcome[128];
	snprintf(welcome,sizeof(welcome),"OK 100 SID:%s Welcome to IE2102 Server\n",SID);
	send(client_fd, welcome, strlen(welcome),0);
	char payload[PAYLOAD +1];

	while(1){
		int len=read_framed_message(client_fd,payload,sizeof(payload));
		if(len==0){
			printf("[CHILD %d] Client %s:%d disconnected\n",getpid(),session.client_ip,session.client_port);
			write_log(session.client_ip,session.client_port,session.is_logged_in?session.username:"unknown","Client disconnected");
			break;
		}
		if(len<0){
			write_log(session.client_ip,session.client_port,"unknown","Frame read error connection closed");
			break;
		}

		if(!check_rate_limit(&rl)){
			send_response(client_fd,"ERR",429,"Too many request slow down");
			write_log(session.client_ip, session.client_port,session.is_logged_in?session.username:"unkown","Rate limit exceeded");
			continue;
		}

		char logmsg[128];
		snprintf(logmsg,sizeof(logmsg),"Recieved: %.80s",payload);
		write_log(session.client_ip, session.client_port,session.is_logged_in?session.username:"unknown",logmsg);
	//handle client commands
		if(strncmp(payload,"REGISTER",8)==0){
			cmd_register(client_fd,payload,&session);
		}else if(strncmp(payload,"LOGIN",5)==0){
			cmd_login(client_fd,payload,&session,&rl);
		}else if(strncmp(payload,"LOGOUT",6)==0){
			cmd_logout(client_fd,&session);
		}else if(strncmp(payload,"WHOAMI",6)==0){
			cmd_whoami(client_fd,&session);
		}else if(strncmp(payload,"QUIT",4)==0){
			send_response(client_fd,"OK",200,"Goodbye");
			write_log(session.client_ip, session.client_port,session.is_logged_in?session.username:"unkown","Client sent QUIT");
			break;
		}else{
			send_response(client_fd,"ERR",400,"Unkown command");
			write_log(session.client_ip, session.client_port,session.is_logged_in?session.username:"unkown","Unkown command received");
		}
	}

}

int create_server_socket(){
	int server_fd;

	server_fd=socket(AF_INET, SOCK_STREAM,0);
	if(server_fd <0){
		perror("socket Failed");
		exit(1);
	}

	int opt=1;
	if(setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))<0){
		perror("Sock opt Failed");
		exit(1);
	}

	struct sockaddr_in server_addr;
	memset(&server_addr,0,sizeof(server_addr));
	server_addr.sin_family =AF_INET;
	server_addr.sin_addr.s_addr =INADDR_ANY;
	server_addr.sin_port =htons(PORT);

	if(bind(server_fd, (struct sockaddr * )&server_addr, sizeof(server_addr)) <0){
		perror("bind failed");
		exit(1);
	}


	if(listen(server_fd,BACKLOG)<0){
		perror("listen Failed");
			exit(1);
	}
	printf("[SERVER] LIstening on POrt %d\n",PORT);
	write_log("0.0.0.0",0,"System","Server Socket Ready");
	return server_fd;
}


int main(){
	log_fp=fopen(LOG,"a");
	if(log_fp == NULL){
		perror("Failed to open Log File");
		exit(1);
	}
	printf("[SERVER] Log file opened :%s\n", LOG);
	base_directory();
	setup_signal_handler();
	int server_fd= create_server_socket();

	printf("[SERVER] Server started. PID:%d\n",getpid());
	printf("[SERVER] Waiting for connections...\n");
	write_log("0.0.0.0",0,"system","Server Started");

	while(1){
		struct sockaddr_in client_addr;
		socklen_t client_len =sizeof(client_addr);

		int client_fd =accept(server_fd, (struct sockaddr *)&client_addr,&client_len);

		if(client_fd<0){
			if(errno ==EINTR)continue;
			perror("accept Failed");
			continue;
		}

		char client_ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET,&client_addr.sin_addr,client_ip,sizeof(client_ip));
		int client_port=ntohs(client_addr.sin_port);
		printf("[Server] New connection from %s:%d\n",client_ip, client_port);
		write_log(client_ip, client_port,"uncknown","Client connected");

		pid_t pid=fork();
		if(pid<0){
			perror("Fork failed");
			close(client_fd);
			continue;
		}
		if(pid==0){
			//child
			close(server_fd);
			handle_client(client_fd,client_addr);
			close(client_fd);
			exit(0);
		}else{
			close(client_fd);
		}
	}
	close(server_fd);
	fclose(log_fp);
	return 0;
}


